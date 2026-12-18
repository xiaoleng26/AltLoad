import AltLoadFFI
import Foundation
import Network

/// Optional recovery for devices that refuse new tunnels over mobile data.
/// Normally the core reuses a live tunnel or opens one with the saved pairing.
@MainActor
final class MobileDataLink: ObservableObject {
    static let shared = MobileDataLink()

    static let guideKey = "vpn.mobileDataAirplaneGuide"
    var guideEnabled: Bool { UserDefaults.standard.bool(forKey: Self.guideKey) }

    enum Step: Equatable {
        case turnOn
        case connecting
        case turnOff
    }

    /// The step on screen, or nil.
    @Published private(set) var step: Step?
    @Published private(set) var vpnOff = false

    private let monitor = NWPathMonitor()
    private let cellular = NWPathMonitor(requiredInterfaceType: .cellular)
    private let wifi = NWPathMonitor(requiredInterfaceType: .wifi)
    private let wired = NWPathMonitor(requiredInterfaceType: .wiredEthernet)
    private var path: NWPath?
    private var cellularPath: NWPath?
    private var skipWait = false
    private var cancelled = false

    private init() {
        monitor.pathUpdateHandler = { path in Task { @MainActor in self.update(path) } }
        cellular.pathUpdateHandler = { path in Task { @MainActor in self.cellularPath = path } }
        wifi.pathUpdateHandler = { path in
            Task { @MainActor in
                // Joining Wi-Fi settles the question for this network.
                if path.status == .satisfied { self.doubtsLocalNetwork = false }
            }
        }
        monitor.start(queue: .main)
        cellular.start(queue: .main)
        wifi.start(queue: .main)
        wired.start(queue: .main)
    }

    private func update(_ path: NWPath) {
        self.path = path
        // Wi-Fi opens new tunnels, so the kept one isn't needed any more.
        if hasLocalNetwork, kept {
            kept = false
            DispatchQueue.global().async { altload_drop_tunnel() }
        }
    }

    private var kept = false

    private var cellularOn: Bool { (cellularPath ?? cellular.currentPath).status == .satisfied }
    private var online: Bool { (path ?? monitor.currentPath).status == .satisfied }

    /// Set when a local network that isn't Wi-Fi (this iPhone's own Personal Hotspot,
    /// say) was taken for one, and iOS still refused the tunnel. Joining Wi-Fi clears it.
    private var doubtsLocalNetwork = false

    private var wifiJoined: Bool { wifi.currentPath.status == .satisfied || wired.currentPath.status == .satisfied }

    /// A network to open tunnels on, as far as AltLoad can tell.
    private var hasLocalNetwork: Bool { NetworkStatus.hasLocalNetwork && !doubtsLocalNetwork }

    /// Network state only. The device handshake decides whether a tunnel works.
    var isNeeded: Bool { !hasLocalNetwork && cellularOn }

    /// After iOS refused the tunnel: whether that may be because what looked like Wi-Fi
    /// isn't, so the Airplane Mode steps are worth a try. True at most once per network.
    func shouldDoubtLocalNetwork(after message: String) -> Bool {
        guard guideEnabled, cellularOn, hasLocalNetwork, !wifiJoined,
              message.contains("Connection refused") || message.contains("nothing answered") else { return false }
        doubtsLocalNetwork = true
        AppLog.shared.info(.vpn, "The tunnel was refused on a network that isn't Wi-Fi; trying the mobile data steps")
        return true
    }

    /// Include the network state when diagnosing failed connections.
    var summary: String {
        let network = wifiJoined ? "Wi-Fi" : NetworkStatus.hasLocalNetwork ? "a local network that isn't Wi-Fi" : "no Wi-Fi"
        return "\(network)\(doubtsLocalNetwork ? " (treated as none)" : ""), mobile data \(cellularOn ? "on" : "off")"
    }

    enum LinkError: LocalizedError {
        case cancelled
        case notInteractive
        case failed(String)

        var errorDescription: String? {
            switch self {
            case .cancelled: String(localized: "Cancelled.")
            case .notInteractive: String(localized: "Finish the mobile data guide before starting another connection.", table: "MobileData")
            case .failed(let message): message
            }
        }
    }

    /// Only prepare the optional recovery session here. Returning hands control
    /// to the normal device operation, including VPN, pairing and tunnel checks.
    func ensure(pairingPath: String, interactive: Bool) async throws {
        guard isNeeded else { return }
        guard step == nil else { throw LinkError.notInteractive }
        guard interactive, guideEnabled else {
            AppLog.shared.info(.vpn, "Mobile data: trying the paired device without changing network settings")
            return
        }
        if kept {
            let alive = await Self.onQueue { pairingPath.withCString { altload_tunnel_is_kept($0) } }
            if alive { return }
            kept = false
        }
        // The network or another foreground request may have changed while awaiting the probe.
        guard isNeeded, guideEnabled else { return }
        guard step == nil else { throw LinkError.notInteractive }

        AppLog.shared.info(.vpn, "Mobile data: asking for Airplane Mode")
        cancelled = false
        skipWait = false
        defer { step = nil }

        step = .turnOn
        try await wait {
            self.vpnOff = !LoopbackVPN.isActive
            return (!self.cellularOn || self.hasLocalNetwork) && LoopbackVPN.isActive
        }
        guard !hasLocalNetwork else { return }

        step = .connecting
        // The listener takes a moment to open.
        try await Task.sleep(for: .seconds(1.5))
        var failure: String?
        for attempt in 1...3 {
            failure = await open(pairingPath: pairingPath)
            if failure == nil || cancelled { break }
            AppLog.shared.error(.vpn, "Mobile data: try \(attempt) failed: \(failure ?? "")")
            try await Task.sleep(for: .seconds(2))
        }
        if cancelled { throw LinkError.cancelled }
        if let failure {
            AppLog.shared.error(.vpn, "Mobile data: couldn't open the tunnel")
            throw LinkError.failed(failure)
        }
        kept = true
        AppLog.shared.info(.vpn, "Mobile data: tunnel open, asking for mobile data again")

        skipWait = false
        step = .turnOff
        try await wait { self.online }
        AppLog.shared.info(.vpn, "Mobile data: back online")
    }

    /// For when iOS doesn't report the change.
    func goOn() { skipWait = true }

    func cancel() {
        cancelled = true
        skipWait = true
    }

    private func wait(until done: @escaping () -> Bool) async throws {
        while !done() {
            if cancelled { throw LinkError.cancelled }
            if skipWait { skipWait = false; return }
            try await Task.sleep(for: .milliseconds(400))
        }
        if cancelled { throw LinkError.cancelled }
    }

    /// Nil once the tunnel is open, else why not.
    private func open(pairingPath: String) async -> String? {
        let endpoints = await RemotePairingPort.endpoints()
        return await Self.onQueue {
            var owned: [UnsafeMutablePointer<CChar>] = []
            defer { owned.forEach { free($0) } }
            func c(_ s: String) -> UnsafePointer<CChar>? {
                guard let p = strdup(s) else { return nil }
                owned.append(p)
                return UnsafePointer(p)
            }
            let buffer = endpoints.cArray(c)
            defer { buffer.deallocate() }
            var config = AltLoadInstallConfig(
                apple_id: nil, password: nil, anisette_url: nil,
                pairing_file_path: c(pairingPath),
                host_name: c("AltLoad"),
                endpoints: UnsafePointer(buffer),
                endpoint_count: endpoints.count,
                ipa_path: nil, device_name: nil, machine_name: nil, server_id: nil,
                capabilities: nil, extensions_mode: 0)
            var error: UnsafeMutablePointer<CChar>?
            let code = altload_keep_tunnel(&config, &error)
            let text = error.map { String(cString: $0) } ?? ""
            if let error { altload_string_free(error) }
            return code == 0 ? nil : (text.isEmpty ? String(localized: "Couldn't open the tunnel (code \(code)).") : text)
        }
    }

    private static func onQueue<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: work()) }
        }
    }
}
