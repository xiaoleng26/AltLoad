import AltLoadFFI
import Darwin
import Foundation
import UIKit

/// The loopback VPN that lets AltLoad reach this iPhone like a computer would.
///
/// An app can't connect to its own iPhone's device services: iOS delivers that
/// over loopback, and remotepairingd doesn't take it as another machine. So
/// 10.7.0.1 is routed into a tunnel that sends each packet back with source and
/// destination swapped, and the connection arrives from an "external" host.
///
/// The tunnel is the "AltLoad" tunnel in the WireGuard app (App Store), the same one
/// SideStore uses, so either app can answer it. Its other
/// end is AltLoad itself: the Rust core answers WireGuard on 127.0.0.1
/// (`core/src/loopback.rs`), so nothing leaves the phone. LocalDevVPN did the same
/// job until it left the App Store. To other apps AltLoad looks like it: same
/// addresses, and it answers `localdevvpn://enable?scheme=…` the way LocalDevVPN did.
enum LoopbackVPN {
    static let wireGuardAppStoreURL = URL(string: "https://apps.apple.com/app/wireguard/id1441195209")!
    static let defaultTargetIP = "10.7.0.1"
    // remotepairingd's port isn't fixed; RemotePairingPort looks it up.

    /// The name of the optional shortcut that switches the tunnel on (Shortcuts' "Set VPN").
    static let shortcutName = "AltLoad VPN"

    static var targetIP: String {
        get {
            let stored = UserDefaults.standard.string(forKey: "vpn.targetIP")?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return (stored?.isEmpty == false) ? stored! : defaultTargetIP
        }
        set {
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed == defaultTargetIP {
                UserDefaults.standard.removeObject(forKey: "vpn.targetIP")
            } else {
                UserDefaults.standard.set(trimmed, forKey: "vpn.targetIP")
            }
        }
    }

    // MARK: - AltLoad's end of the tunnel

    /// Starts AltLoad's end of the WireGuard tunnel. Cheap; called at launch, when
    /// AltLoad comes to the front, and by the core before every connection.
    static func startResponder() {
        if altload_loopback_start() != 0 {
            let error = takeString(altload_loopback_error())
            AppLog.shared.info(.vpn, "AltLoad's tunnel end couldn't start: \(error)")
        }
    }

    /// Opens AltLoad's end again from scratch, for when it's running but doesn't answer.
    static func restartResponder() {
        altload_loopback_stop()
        startResponder()
    }

    /// Lets another app (SideStore, say) answer the tunnel while AltLoad is in the
    /// background with nothing to do. Suspended, AltLoad would hold the port without
    /// answering. `startResponder` takes it back.
    @MainActor
    static func releaseIfIdle() {
        guard !AltServerHost.shared.staysAwake, !InstallController.shared.isBusy,
              !PairingController.shared.isRunning, !AutoRefresh.shared.running,
              !LocationSpoofer.shared.isRunning else { return }
        altload_loopback_stop()
    }

    /// The WireGuard config, written to a file the share sheet can hand to WireGuard.
    static var configFileURL: URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("AltLoad.conf")
        let text = takeString(altload_loopback_config())
        try? text.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    private static func takeString(_ pointer: UnsafeMutablePointer<CChar>?) -> String {
        guard let pointer else { return "" }
        defer { altload_string_free(pointer) }
        return String(cString: pointer)
    }

    // MARK: - State

    /// Keeps AltLoad running in the background (silent audio, shared with AltServer)
    /// so other apps can use the tunnel while AltLoad isn't on screen, like they
    /// could with LocalDevVPN. On by default.
    static var keepAnswering: Bool {
        get { UserDefaults.standard.object(forKey: "vpn.keepAnswering") as? Bool ?? true }
        set {
            UserDefaults.standard.set(newValue, forKey: "vpn.keepAnswering")
            Task { @MainActor in AltServerHost.shared.applyKeepAwake() }
        }
    }

    /// Set once the VPN has been seen on, so buttons say "Turn On" instead of "Set Up".
    static var wasSetUp: Bool {
        get { UserDefaults.standard.bool(forKey: "vpn.seenActive") }
        set { UserDefaults.standard.set(newValue, forKey: "vpn.seenActive") }
    }

    /// The user made the "AltLoad VPN" shortcut, so AltLoad can switch the tunnel on itself.
    static var usesShortcut: Bool {
        get { UserDefaults.standard.bool(forKey: "vpn.useShortcut") }
        set { UserDefaults.standard.set(newValue, forKey: "vpn.useShortcut") }
    }

    /// Check the route to the target. A VPN can reflect it from a different subnet.
    /// LoopbackCheck and the device handshake still verify actual connectivity.
    static var isActive: Bool {
        guard let source = routeSource(to: targetIP) else { return false }
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return false }
        defer { freeifaddrs(head) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let name = String(cString: entry.pointee.ifa_name)
            guard name.hasPrefix("utun"),
                  let addr = entry.pointee.ifa_addr,
                  addr.pointee.sa_family == sa_family_t(AF_INET),
                  (entry.pointee.ifa_flags & UInt32(IFF_UP)) != 0 else { continue }

            let local = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee.sin_addr.s_addr
            }
            if local == source { return true }
        }
        return false
    }

    /// UDP connect selects the local source address without sending a datagram.
    /// Never treat an unrelated, active utun as evidence of a route to this host.
    private static func routeSource(to host: String) -> in_addr_t? {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(49152).bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else { return nil }

        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let selected = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, size) == 0 && getsockname(fd, $0, &size) == 0
            }
        }
        guard selected, address.sin_addr.s_addr != INADDR_ANY else { return nil }
        return address.sin_addr.s_addr
    }

    /// "Turn On VPN" once it has been set up, "Set Up VPN" before.
    @MainActor
    static var actionTitle: String {
        wasSetUp ? String(localized: "Turn On VPN") : String(localized: "Set Up VPN")
    }

    // MARK: - Turning it on

    /// Switches the tunnel on where AltLoad can, or shows how. iOS doesn't let one
    /// app switch another app's VPN, so AltLoad goes through the user's
    /// "AltLoad VPN" shortcut when they made one. (AltLoad answers localdevvpn://
    /// itself now, so that link can't reach the real LocalDevVPN any more.)
    @MainActor
    static func turnOn() {
        startResponder()
        if usesShortcut, let url = shortcutURL {
            AppLog.shared.info(.vpn, "Running the \(shortcutName) shortcut to turn the VPN on")
            UIApplication.shared.open(url)
        } else {
            VPNGuide.shared.isPresented = true
        }
    }

    // MARK: - Standing in for LocalDevVPN

    /// `localdevvpn://enable?scheme=sidestore` and `disable`, as apps built for
    /// LocalDevVPN send them: make sure the tunnel works, then go back to that app
    /// through `<scheme>://`. AltLoad can't switch WireGuard off, so `disable` only
    /// goes back.
    @MainActor
    static func handleLocalDevVPNLink(_ url: URL) {
        let back = URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?.first(where: { $0.name == "scheme" })?.value
            .flatMap { URL(string: "\($0)://") }
        AppLog.shared.info(.vpn, "Another app asked for LocalDevVPN (\(url.host() ?? "open"))")
        startResponder()
        AltServerHost.shared.applyKeepAwake()
        guard url.host() == "enable", !isActive else {
            returnAfterAMoment(to: back)
            return
        }
        VPNGuide.shared.returnTo = back
        turnOn()
    }

    /// Goes back to the app that asked, a second after the tunnel is up, as
    /// LocalDevVPN did. Gives up waiting after a few seconds and goes back anyway.
    @MainActor
    static func returnAfterAMoment(to url: URL?) {
        guard let url else { return }
        Task { @MainActor in
            for _ in 0..<12 where !isActive { try? await Task.sleep(for: .milliseconds(500)) }
            try? await Task.sleep(for: .seconds(1))
            await UIApplication.shared.open(url)
        }
    }

    /// Runs the shortcut and comes back: altload://vpn-on, or altload://vpn-shortcut-missing.
    private static var shortcutURL: URL? {
        var c = URLComponents(string: "shortcuts://x-callback-url/run-shortcut")!
        c.queryItems = [
            URLQueryItem(name: "name", value: shortcutName),
            URLQueryItem(name: "x-success", value: "altload://vpn-on"),
            URLQueryItem(name: "x-cancel", value: "altload://vpn-on"),
            URLQueryItem(name: "x-error", value: "altload://vpn-shortcut-missing"),
        ]
        return c.url
    }

    /// Handles altload://vpn-on and altload://vpn-shortcut-missing. True when it was one.
    @MainActor
    static func handle(_ url: URL) -> Bool {
        switch url.host() {
        case "vpn-on":
            if let back = VPNGuide.shared.returnTo {
                VPNGuide.shared.returnTo = nil
                returnAfterAMoment(to: back)
            }
            return true
        case "vpn-shortcut-missing":
            AppLog.shared.info(.vpn, "The \(shortcutName) shortcut didn't run")
            usesShortcut = false
            VPNGuide.shared.isPresented = true
            return true
        default:
            return false
        }
    }

    @MainActor private static var lastLogged: Bool?

    /// Writes the VPN state to the log when it changed since last time.
    @MainActor
    static func logState() {
        let active = isActive
        if active { wasSetUp = true }
        guard active != lastLogged else { return }
        lastLogged = active
        AppLog.shared.info(.vpn, active ? "VPN is on (target \(targetIP))" : "VPN is off")
    }
}

/// Whether the VPN setup guide is showing; any screen can open it.
@MainActor
final class VPNGuide: ObservableObject {
    static let shared = VPNGuide()
    @Published var isPresented = false
    /// The app to go back to once the tunnel is on, when one asked through localdevvpn://.
    var returnTo: URL?
}
