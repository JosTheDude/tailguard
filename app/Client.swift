import AppKit
import Network
import OSLog

struct Device: Codable, Hashable {
    var id = "", name = "", host = "", ip = ""
    var online = false, exit = false
    var tailnet = "", clash = false
}

struct Account: Codable, Hashable {
    var id = "", tailnet = "", login = ""
    var on = false, state = "", ip = ""
    var name: String { login.isEmpty ? "New tailnet" : tailnet }
    var title: String { login.isEmpty || tailnet == login ? name : "\(tailnet) · \(login)" }
    var detail: String {
        switch state {
        case "Running": "Connected as \(ip)"
        case "NeedsLogin": "Needs you to log in"
        case "NeedsMachineAuth": "An admin needs to approve this Mac"
        case "": on ? "Not running" : "Off"
        default: "Starting…"
        }
    }
}

struct OpenVPNProfile: Codable, Hashable {
    var name = "", host = "", login = false, challenge = ""
}

/// Mirrors `Status` in daemon/engine.go.
struct Status: Codable, Equatable {
    var version = "", state = "off"
    var wireguard = false, wireguardUp = false, wireguardError = "", fullTunnel = false
    var tailscale = false, tailscaleState = "", tailscaleError = "", tailnet = "", selfIP = "", loginURL = ""
    var devices: [Device] = [], severalTailnets = false
    var exitNode = "", exitUp = false
    var accounts: [Account] = [], account = ""
    var privacy = false, privacyActive = false, privacyError = ""
    var lan = false, reconnect = false
    var cisco = false, ciscoUp = false, ciscoIP = "", ciscoError = "", ciscoKept = false, keepCisco = false
    var profiles: [String] = [], active = ""
    var warp = false, warpActive = false
    var openvpn = false, openvpnUp = false, openvpnIP = "", openvpnError = ""
    var openvpnProfiles: [OpenVPNProfile] = [], openvpnActive = "", openvpnURL = "", openvpnQuestion = ""

    /// The tailnets that are on beside the main one.
    var extras: [Account] { accounts.filter { $0.on && $0.id != account } }
    var exitName: String { devices.first { $0.id == exitNode }?.name ?? "Unavailable" }
    /// What carries public traffic, or nil when that is the normal connection.
    var carrier: String? { exitUp ? exitNode : wireguardUp && fullTunnel ? (warpActive ? Tool.warp.title : active) : nil }
}

private struct Request: Encodable {
    var op: String
    var key = "", value = false, name = "", config = ""
}

private struct Reply: Decodable {
    var status: Status?
    var diagnostics, error, done: String?
}

private struct OldReply: Decodable {
    struct Status: Decodable { var version: String }
    var status: Status
}

/// Talks to tailguardd over its Unix socket. The daemon pushes changes, so nothing here polls.
@MainActor final class Client: ObservableObject {
    enum Helper { case missing, connecting, ready }

    @Published var status = Status()
    @Published var helper = Helper.connecting
    @Published var error: String?
    @Published var publicIP: String?
    @Published var busy = false
    @Published var succeeded: [String: Int] = [:] // how often each request, or a copy, has worked
    @Published var savedTools = UserDefaults.standard.stringArray(forKey: "tools") { // nil until the user picks
        didSet { UserDefaults.standard.set(savedTools, forKey: "tools") }
    }
    @Published var update = Client.newer(UserDefaults.standard.string(forKey: "latestVersion"), than: Client.bundledVersion)
    @Published var updateChecked = UserDefaults.standard.object(forKey: "updateChecked") as? Date
    @Published var checkingUpdate = false

    private let log = Logger(subsystem: "io.github.josthedude.Tailguard", category: "client")
    private var connection: NWConnection?
    private var buffer = Data()
    private var openLogin = false
    private var startingTailscale = false
    private var openvpnAsked = "" // the last question from the helper, also once it is answered here
    var importing: [String] = [] // files whose replies are still to come, in order
    private var importProblems: [String] = []
    private var resuming = false
    private var installing = false
    private var lookup: Task<Void, Never>?
    private var signIn: CiscoWindow?
    private var signInTask: Task<Void, Never>?
    @Published var pane = Pane.general
    var openSettings: (Pane) -> Void = { _ in } // set by MenuBar, which owns the windows
    var openSetup: () -> Void = {}
    @Published var signingIn = false
    @Published var presets: [CiscoPreset] = []
    @Published var presetsError = ""
    var loginSite: String? { presets.first { $0.host == server?.host }?.login }
    @Published var server = UserDefaults.standard.data(forKey: "cisco").flatMap { try? JSONDecoder().decode(CiscoServer.self, from: $0) } {
        didSet { UserDefaults.standard.set(try? JSONEncoder().encode(server), forKey: "cisco") }
    }

    static let bundledVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "dev"
    var helperOutdated: Bool { helper == .ready && status.version != Self.bundledVersion }
    /// A helper too old to understand says nothing but its version, so nothing is known about the tools.
    var helperUnreadable: Bool { helperOutdated && status.state == "off" }

    func connect() {
        guard connection == nil else { return }
        guard FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/io.github.josthedude.tailguardd.plist") else {
            helper = .missing
            return
        }
        helper = .connecting
        let c = NWConnection(to: .unix(path: "/var/run/tailguard/tailguardd.sock"), using: .tcp)
        connection = c
        buffer = Data()
        c.stateUpdateHandler = { [weak self] state in
            MainActor.assumeIsolated {
                switch state {
                case .ready: self?.send("resume")
                case .waiting, .failed: self?.dropped(c)
                default: break
                }
            }
        }
        receive(c)
        c.start(queue: .main)
    }

    private func dropped(_ c: NWConnection) {
        guard connection === c else { return }
        c.cancel()
        connection = nil
        helper = .connecting
        busy = installing // the reply it was waiting for is not coming
        importing = []
        log.info("helper connection lost, retrying")
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self.connect() }
    }

    private func receive(_ c: NWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, ended, error in
            MainActor.assumeIsolated {
                guard let self, self.connection === c else { return }
                self.buffer.append(data ?? Data())
                while let end = self.buffer.firstIndex(of: 10) {
                    let line = self.buffer[..<end]
                    self.buffer = Data(self.buffer[(end + 1)...])
                    do { self.handle(try JSONDecoder().decode(Reply.self, from: line)) }
                    catch {
                        // An older helper: its version is all that is needed to offer the update
                        if let old = try? JSONDecoder().decode(OldReply.self, from: line), old.status.version != Self.bundledVersion {
                            self.status = Status()
                            self.status.version = old.status.version
                            self.helper = .ready
                        }
                        self.log.error("unreadable reply from helper")
                    }
                }
                if ended || error != nil { self.dropped(c) } else { self.receive(c) }
            }
        }
    }

    private func handle(_ reply: Reply) {
        if let s = reply.status {
            let wasCarrier = status.carrier, wasCisco = status.cisco, wasURL = status.openvpnURL, wasAsked = openvpnAsked
            status = s
            helper = .ready
            openvpnAsked = s.openvpnQuestion
            keepTools()
            if s.carrier != wasCarrier { checkIP() }
            if s.ciscoUp { resuming = false }
            if resuming, wasCisco, !s.cisco { signInCisco() } // the server had ended the session
            if s.openvpnURL != wasURL { openOpenVPNPage() }
            if s.openvpnQuestion != wasAsked, !s.openvpnQuestion.isEmpty {
                // Not on the main queue, which would hold back every reply while the question is open
                RunLoop.main.perform { MainActor.assumeIsolated { self.askOpenVPN(s.openvpnQuestion) } }
            }
            if startingTailscale, s.tailscale, s.tailscaleState == "NeedsLogin" { startingTailscale = false; login() }
        }
        // Checked on every reply: if the link already existed, logging in changes nothing and no status follows
        if openLogin, let url = URL(string: status.loginURL), ["https", "http"].contains(url.scheme) { // http: a custom server at home
            openLogin = false
            NSWorkspace.shared.open(url)
        }
        if let text = reply.diagnostics { copy(text) }
        if let done = reply.done {
            busy = false
            if reply.error == nil { succeeded[done, default: 0] += 1 }
            if done == "import" || done == "openvpn-import" { imported(reply.error) } else if done != "refresh" && done != "resume" { error = reply.error }
            if done == "openvpn-answer", reply.error != nil { status.openvpnQuestion = openvpnAsked } // still waiting, so it can be answered again
            if done == "cisco-resume", reply.error != nil { resuming = false }
            if done == "pause" { NSApp.terminate(nil) }
        }
    }

    func send(_ op: String, key: String = "", value: Bool = false, name: String = "", config: String = "") {
        guard let connection, let data = try? JSONEncoder().encode(Request(op: op, key: key, value: value, name: name, config: config))
        else { return }
        busy = op != "refresh"
        connection.send(content: data + [10], completion: .idempotent)
    }

    func set(_ key: String, _ value: Bool) {
        startingTailscale = false
        send("set", key: key, value: value)
    }

    /// Turns Tailscale on and opens the login page once it is ready for one.
    func startTailscale() {
        if status.tailscaleState == "NeedsLogin" { return login() }
        set("tailscale", true)
        startingTailscale = true
    }

    /// An abandoned login must not open the browser later.
    func forgetPendingLogin() { (startingTailscale, openLogin) = (false, false) }

    func opened() {
        connect()
        send("refresh")
        checkIP()
        loadPresets()
        if helper == .ready { Telemetry.send(tools: tools.map(\.rawValue)) }
        if UserDefaults.standard.object(forKey: "checkUpdates") as? Bool ?? true,
           updateChecked.map({ Date.now.timeIntervalSince($0) > 86400 }) ?? true { checkUpdate() }
    }

    /// An empty tailnet means the main one.
    func login(_ tailnet: String = "") {
        openLogin = true
        send("login", name: tailnet)
    }

    /// An empty server means Tailscale's own.
    func addAccount(server: String = "") {
        openLogin = true
        send("account-add", name: server)
    }

    func addCustomServer() {
        guard let typed = ask("Custom server", "The address of your own control server, such as Headscale.", example: "https://vpn.example.com"),
              !typed.isEmpty else { return }
        addAccount(server: typed)
    }

    private func ask(_ title: String, _ detail: String, example: String) -> String? {
        let alert = NSAlert(), field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        alert.messageText = title
        alert.informativeText = detail
        field.placeholderString = example
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: "Continue")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertFirstButtonReturn ? field.stringValue.trimmingCharacters(in: .whitespaces) : nil
    }

    func turnAccount(_ id: String, on: Bool) {
        forgetPendingLogin()
        send("account", value: on, name: id)
    }

    private func loadPresets() {
        do { (presets, presetsError) = (try CiscoPreset.load(), "") } catch { (presets, presetsError) = ([], error.localizedDescription) }
    }

    func savePresets(_ new: [CiscoPreset]) throws {
        try CiscoPreset.save(new)
        // A login no preset can use any more should not stay behind
        for site in Set(presets.compactMap(\.login)).subtracting(new.compactMap(\.login)) { SavedLogin.forget(site) }
        presets = new
    }

    func forgetLogin(_ site: String) {
        SavedLogin.forget(site)
        objectWillChange.send() // the Keychain is not observed
    }

    func typeServer(_ kind: VPNKind) {
        guard let text = ask("\(kind.title) server", "The address you would type into \(kind == .cisco ? "Cisco Secure Client" : kind == .fortinet ? "FortiClient" : "GlobalProtect").",
                             example: "vpn.example.edu") else { return }
        guard let typed = CiscoServer(typed: text, type: kind) else {
            return error = "Type a server name such as vpn.example.edu.\(kind == .cisco ? " Custom ports are not supported." : "")"
        }
        useServer(typed)
    }

    func useServer(_ wanted: CiscoServer) {
        error = nil
        busy = true
        Task {
            defer { busy = false }
            do {
                var found = wanted
                switch wanted.kind {
                case .cisco: found = try await Cisco.groups(wanted)
                case .globalprotect: _ = try await GlobalProtect.find(wanted.host)
                case .fortinet: break // has no page that would tell it apart
                }
                logOutCisco()
                server = found
            } catch { self.error = error.localizedDescription }
        }
    }

    func useGroup(_ group: String) {
        logOutCisco()
        server?.group = group
    }

    /// Turning it on resumes a session that is still signed in, and otherwise opens the server's login page.
    func setCisco(_ on: Bool) {
        if signingIn { return cancelSignIn() }
        resuming = on && status.ciscoKept
        if resuming { send("cisco-resume") } else if on { signInCisco() } else { send("cisco") }
    }

    func logOutCisco() {
        resuming = false
        if status.cisco || status.ciscoKept { send("cisco-logout") }
    }

    private func cancelSignIn() {
        signInTask?.cancel()
        signIn?.close()
    }

    private func signInCisco() {
        resuming = false
        guard !signingIn, let server else { return }
        signingIn = true
        error = nil
        signInTask = Task {
            defer { signingIn = false; signIn = nil }
            do {
                guard let session = try await session(server), !Task.isCancelled else { return }
                send("cisco", key: server.kind.rawValue, name: session.host, config: session.token)
                try signIn?.offerToSave()
            } catch { if !Task.isCancelled { self.error = error.localizedDescription } }
        }
    }

    /// Nil when the user cancels.
    private func session(_ server: CiscoServer) async throws -> VPNSession? {
        switch server.kind {
        case .cisco:
            guard let challenge = try await Cisco.challenge(server) else { return try await passwordSession(server) }
            guard let answer = try await web(WebSignIn(host: server.host, start: challenge.login, cookie: challenge.cookie, final: challenge.final)) else { return nil }
            return VPNSession(host: server.host, token: try await Cisco.session(challenge, token: answer.token))
        case .globalprotect:
            let (page, gateway) = try await GlobalProtect.find(server.host)
            guard let page else { return try await passwordSession(server) }
            guard let answer = try await web(page) else { return nil }
            return try await Openconnect.session(Openconnect.arguments(server, user: answer.user, field: answer.field, gateway: gateway), secret: answer.token) {
                // The gateway behind the portal can want its own sign-in, usually already done as far as the login page knows
                guard $1.hasPrefix(answer.field) else { return try self.answer($0, $1) }
                guard let host = $0.matches(of: #/POST https:\/\/([^\/\s]+)\/ssl-vpn\//#).last?.1, let page = try await GlobalProtect.page(String(host), gateway: true)
                else { throw CiscoError("The gateway did not offer a sign-in page.") }
                guard let second = try await self.web(page) else { return nil }
                guard second.field == answer.field else { throw CiscoError("The gateway wants a different sign-in than its portal, which Tailguard does not support.") }
                return second.token
            }
        case .fortinet:
            return try await passwordSession(server) {
                try await self.web(Fortinet.page(server)).map { VPNSession(host: server.host, token: "SVPNCOOKIE=\($0.token)") }
            }
        }
    }

    private func web(_ page: WebSignIn) async throws -> WebSignIn.Answer? {
        let window = CiscoWindow(page, site: loginSite)
        signIn = window
        return try await window.answer()
    }

    /// `web` is there for servers that cannot say whether they sign in on a web page, so the user picks.
    private func passwordSession(_ server: CiscoServer, web: (() async throws -> VPNSession?)? = nil) async throws -> VPNSession? {
        let user = NSTextField(), password = NSSecureTextField()
        (user.placeholderString, password.placeholderString) = ("Username", "Password")
        switch form("Sign in to \(server.host)", "Your password goes to this server\(server.kind == .globalprotect ? " and the gateway it picks," : "") and is not saved.",
                    [user, password], other: web == nil ? nil : "Use Web Page (SSO)…") {
        case .alertFirstButtonReturn:
            return try await Openconnect.session(Openconnect.arguments(server, user: user.stringValue, field: nil), secret: password.stringValue) { try self.answer($0, $1) }
        case .alertThirdButtonReturn: return try await web?()
        default: return nil
        }
    }

    private func form(_ title: String, _ detail: String, _ fields: [NSTextField], other: String? = nil) -> NSApplication.ModalResponse {
        let alert = NSAlert(), box = NSView(frame: NSRect(x: 0, y: 0, width: 260, height: 32 * fields.count - 8))
        for (i, field) in fields.enumerated() {
            field.frame = NSRect(x: 0, y: 32 * (fields.count - 1 - i), width: 260, height: 24)
            box.addSubview(field)
            if i > 0 { fields[i - 1].nextKeyView = field }
        }
        alert.messageText = title
        alert.informativeText = detail
        alert.accessoryView = box
        alert.window.initialFirstResponder = fields.first
        alert.addButton(withTitle: "Sign In")
        alert.addButton(withTitle: "Cancel")
        if let other { alert.addButton(withTitle: other) }
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal()
    }

    func setOpenVPN(_ on: Bool) {
        guard on else { return send("openvpn") }
        guard let profile = status.openvpnProfiles.first(where: { $0.name == status.openvpnActive }) else { return error = "Import an OpenVPN profile first." }
        let user = NSTextField(), password = NSSecureTextField(), code = NSSecureTextField()
        (user.placeholderString, password.placeholderString, code.placeholderString) = ("Username", "Password", profile.challenge)
        let fields = (profile.login ? [user, password] : []) + (profile.challenge.isEmpty ? [] : [code])
        if !fields.isEmpty, form("Sign in to \(profile.host)", "What you type goes to this server and is not saved.", fields) != .alertFirstButtonReturn { return }
        send("openvpn", key: code.stringValue, value: true, name: user.stringValue, config: password.stringValue)
    }

    /// Only https, because the server chose this address.
    func openOpenVPNPage() {
        if let url = URL(string: status.openvpnURL), url.scheme?.lowercased() == "https" { NSWorkspace.shared.open(url) }
    }

    func askOpenVPN(_ question: String) {
        guard status.openvpnQuestion == question else { return }
        let field = NSSecureTextField()
        let answer = form("Your OpenVPN server asks", question, [field])
        guard status.openvpnQuestion == question else { return } // it gave up waiting
        status.openvpnQuestion = "" // or the same question, if it came twice, would be asked twice
        if answer == .alertFirstButtonReturn { send("openvpn-answer", config: field.stringValue) } else { setOpenVPN(false) }
    }

    /// Turning it on the first time registers this Mac with Cloudflare, which means accepting its terms.
    func setWARP(_ on: Bool) {
        guard on, !status.warp else { return send("warp", value: on) }
        let alert = NSAlert(), link = NSTextField(labelWithAttributedString: NSAttributedString(string: "Read Cloudflare’s terms", attributes: [
            .link: URL(string: "https://www.cloudflare.com/application/terms/")!, .font: NSFont.systemFont(ofSize: NSFont.systemFontSize)]))
        (link.isSelectable, link.allowsEditingTextAttributes) = (true, true) // or the link cannot be clicked
        link.sizeToFit()
        alert.messageText = "Set up Cloudflare WARP?"
        alert.informativeText = "This registers this Mac with Cloudflare, without an account, and connects. Cloudflare then carries your internet traffic, under its terms."
            + (status.on.contains(.wireguard) ? " WireGuard turns off." : "")
        alert.accessoryView = link
        alert.addButton(withTitle: "Accept and Turn On")
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Import WARP Profile…")
        NSApp.activate(ignoringOtherApps: true)
        switch alert.runModal() {
        case .alertFirstButtonReturn: send("warp", value: true)
        case .alertThirdButtonReturn: importProfiles(.warp)
        default: break
        }
    }

    /// Passes on what the server asks during a sign-in: a one-time code, the password again, or which gateway to use.
    private func answer(_ log: String, _ prompt: String) throws -> String? {
        let alert = NSAlert(), field: NSControl
        if let choices = prompt.firstMatch(of: #/\[(.+)\]:$/#)?.1.split(separator: "|"), choices.count > 1 {
            let menu = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 260, height: 26))
            menu.addItems(withTitles: choices.map(String.init))
            alert.messageText = "Choose a gateway"
            field = menu
        } else {
            alert.messageText = prompt.trimmingCharacters(in: CharacterSet(charactersIn: ": "))
            field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        }
        alert.informativeText = Openconnect.message(log)
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: "Continue")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        return (field as? NSPopUpButton)?.titleOfSelectedItem ?? field.stringValue
    }

    /// Quitting puts the network back first. If the helper is gone there is nothing to wait for.
    func quit() {
        cancelSignIn()
        if helper == .ready { send("pause") } else { NSApp.terminate(nil) }
    }

    /// Asks Cloudflare which address this Mac really appears from, over the same route every other app uses.
    func checkIP() {
        lookup?.cancel()
        publicIP = nil
        guard status.carrier != nil else { return }
        lookup = Task {
            let config = URLSessionConfiguration.ephemeral // no reused connection from before the tunnel came up
            config.timeoutIntervalForRequest = 8
            guard let (data, _) = try? await URLSession(configuration: config).data(from: URL(string: "https://www.cloudflare.com/cdn-cgi/trace")!),
                  let ip = String(decoding: data, as: UTF8.self).split(separator: "\n").first(where: { $0.hasPrefix("ip=") })?.dropFirst(3).description,
                  IPv4Address(ip) != nil || IPv6Address(ip) != nil, !Task.isCancelled else { return }
            publicIP = ip
        }
    }

    static func newer(_ latest: String?, than current: String) -> String? {
        guard let latest else { return nil }
        let new = latest.split(separator: "-", maxSplits: 1).map(String.init), old = current.split(separator: "-", maxSplits: 1).map(String.init)
        var order = new[0].compare(old[0], options: .numeric)
        if order == .orderedSame { // a beta such as 0.4.0-beta.1 comes before 0.4.0
            order = new.count == 2 && old.count == 2 ? new[1].compare(old[1], options: .numeric) : new.count < old.count ? .orderedDescending : .orderedSame
        }
        return order == .orderedDescending ? latest : nil
    }

    static func newest(inFeed feed: String) -> String? {
        feed.matches(of: #/href="https://github\.com/JosTheDude/tailguard/releases/tag/v(\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?)"/#)
            .map { String($0.1) }.reduce(nil) { newer($1, than: $0 ?? "0") ?? $0 }
    }

    /// The Homebrew cask this was installed from. tailguard@beta gets finished versions too.
    static var cask: String? {
        ["tailguard@beta", "tailguard"].first { FileManager.default.fileExists(atPath: "/opt/homebrew/Caskroom/\($0)") }
    }

    /// Whether to hear about betas, until the user chooses.
    static let betaByDefault = bundledVersion.contains("-") || cask == "tailguard@beta"

    /// GitHub redirects releases/latest to the newest finished release, whose tag is the version. The feed has betas too,
    /// and unlike the API has no limit per address, which people behind the same VPN would share.
    /// Only a check you asked for reports a failure.
    func checkUpdate(asked: Bool = false) {
        guard !checkingUpdate else { return }
        checkingUpdate = true
        if asked { error = nil }
        Task {
            defer { checkingUpdate = false }
            let betas = UserDefaults.standard.object(forKey: "betaUpdates") as? Bool ?? Self.betaByDefault
            var request = URLRequest(url: URL(string: "https://github.com/JosTheDude/tailguard/releases\(betas ? ".atom" : "/latest")")!, timeoutInterval: 15)
            request.httpMethod = betas ? "GET" : "HEAD"
            guard let (data, response) = try? await URLSession(configuration: .ephemeral).data(for: request),
                  (response as? HTTPURLResponse)?.statusCode == 200, response.url?.host() == "github.com",
                  let latest = betas ? Self.newest(inFeed: String(decoding: data, as: UTF8.self))
                    : response.url?.lastPathComponent.wholeMatch(of: #/v(\d+(?:\.\d+)+)/#).map({ String($0.1) }) else {
                if asked { error = "Could not check for updates. GitHub did not answer as expected." }
                return
            }
            update = Self.newer(latest, than: Self.bundledVersion)
            updateChecked = .now
            UserDefaults.standard.set(latest, forKey: "latestVersion")
            UserDefaults.standard.set(updateChecked, forKey: "updateChecked")
        }
    }

    /// A beta offered before the switch was turned off should not stay.
    func betaUpdatesChanged() {
        update = nil
        UserDefaults.standard.removeObject(forKey: "latestVersion")
        checkUpdate(asked: true)
    }

    static func updateCommand(_ version: String, cask: String) -> String {
        cask == "tailguard" && version.contains("-") // the regular cask has no betas
            ? "brew uninstall --cask tailguard && brew install --cask JosTheDude/tap/tailguard@beta"
            : "brew update && brew upgrade --cask \(cask)"
    }

    func showUpdate() {
        guard let update else { return }
        let page = URL(string: "https://github.com/JosTheDude/tailguard/releases/tag/v\(update)")!
        guard let cask = Self.cask else { NSWorkspace.shared.open(page); return } // it has the download and the steps
        let command = Self.updateCommand(update, cask: cask), alert = NSAlert()
        alert.messageText = "Update to Tailguard \(update)"
        alert.informativeText = "Run this in Terminal, then open Tailguard and choose Update Helper… if it offers.\n\n\(command)"
        alert.addButton(withTitle: "Copy Command")
        alert.addButton(withTitle: "What’s New")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        switch alert.runModal() {
        case .alertFirstButtonReturn: copy(command)
        case .alertSecondButtonReturn: NSWorkspace.shared.open(page)
        default: break
        }
    }

    func importProfiles(_ tool: Tool = .wireguard) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = tool != .warp
        panel.message = switch tool {
        case .warp: "Choose a WireGuard config made for Cloudflare WARP."
        case .openvpn: "Choose .ovpn files from your work, school or own server."
        default: "Choose WireGuard configs from your VPN provider or your own server."
        }
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK else { return }
        importProblems = []
        for url in panel.urls {
            guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size < (tool == .openvpn ? 32768 : 16384), // .ovpn files have certificates in them
                  let text = try? String(contentsOf: url, encoding: .utf8) else {
                importProblems.append("\(url.lastPathComponent) is not \(tool == .openvpn ? "an OpenVPN" : "a WireGuard") config.")
                continue
            }
            if connection != nil { importing.append(panel.urls.count > 1 ? url.lastPathComponent : "") }
            send(tool == .openvpn ? "openvpn-import" : "import", name: Self.profileName(url, tool), config: text)
        }
        if !importProblems.isEmpty { error = importProblems.joined(separator: "\n") }
    }

    /// The reply for one file. Problems with the others stay in view.
    func imported(_ problem: String?) {
        let file = importing.isEmpty ? "" : importing.removeFirst()
        if let problem { importProblems.append(file.isEmpty ? problem : "\(file): \(problem)") }
        busy = !importing.isEmpty
        error = importProblems.isEmpty ? nil : importProblems.joined(separator: "\n")
    }

    /// The file's name in the characters the helper takes. OpenVPN's are often called user@server.
    static func profileName(_ file: URL, _ tool: Tool) -> String {
        if tool == .warp { return tool.title }
        let name = file.deletingPathExtension().lastPathComponent.precomposedStringWithCanonicalMapping.replacing(#/[^\p{L}\p{N} ._()\-]+/#, with: "-").drop { !$0.isLetter && !$0.isNumber }
        if tool == .wireguard, name == Tool.warp.title { return "\(name) (WireGuard)" } // the helper keeps WARP under that name
        return name.isEmpty ? "Profile" : String(name.prefix(64))
    }

    /// Also repairs a helper that is not responding, since installing again keeps profiles and login.
    func updateHelper() {
        guard helper == .ready, !helperOutdated else { return helperCommand("install") }
        let alert = NSAlert()
        alert.messageText = "The helper is up to date"
        alert.informativeText = "It is version \(status.version), the same as the app."
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    func uninstallHelper() {
        let alert = NSAlert()
        alert.messageText = "Uninstall the helper?"
        alert.informativeText = "This deletes your imported WireGuard, WARP and OpenVPN profiles and logs this Mac out of every tailnet. To update the helper, use Update Helper… instead."
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Uninstall").hasDestructiveAction = true
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertSecondButtonReturn { helperCommand("uninstall") }
    }

    /// Runs the bundled helper's own install or uninstall command behind the standard macOS admin prompt.
    func helperCommand(_ command: String) {
        guard !installing else { return }
        let script = """
        on run argv
            do shell script (quoted form of item 1 of argv) & " \(command) --uid " & (item 2 of argv) with administrator privileges
        end run
        """
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", script, Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/tailguardd").path, String(getuid())]
        let pipe = Pipe()
        p.standardError = pipe
        installing = true
        busy = true
        p.terminationHandler = { p in
            let message = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            let failed = p.terminationStatus != 0
            DispatchQueue.main.async {
                self.installing = false
                self.busy = false
                self.error = failed && !message.contains("-128") ? message : nil // -128: cancelled
                self.connection?.cancel()
                self.connection = nil
                self.status = Status()
                self.connect()
            }
        }
        do { try p.run() } catch { installing = false; busy = false; self.error = error.localizedDescription }
    }

    func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        succeeded["copy", default: 0] += 1
    }
}
