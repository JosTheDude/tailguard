// What the kinds of other VPN need to sign in, beyond Cisco's own exchange in Cisco.swift.
import AppKit

/// The raw values are in presets.json and in requests to the helper.
enum VPNKind: String, Codable, CaseIterable {
    case cisco, globalprotect, fortinet

    var title: String {
        switch self {
        case .cisco: "Cisco"
        case .globalprotect: "GlobalProtect"
        case .fortinet: "Fortinet"
        }
    }
    var beta: Bool { self != .cisco }
    /// What `group` picks on this kind of server.
    var groupTitle: String {
        switch self {
        case .cisco: "Group"
        case .globalprotect: "Gateway"
        case .fortinet: "Realm"
        }
    }
}

struct VPNSession { let host: String, token: String }

/// A sign-in that happens on a web page, and how to tell that it is done.
struct WebSignIn {
    let host: String
    var start: URL?, html: String? // one of them
    var cookie: String? // the answer is in this cookie, or in GlobalProtect's headers when nil
    var final = "" // the page that has it

    var hostname: String { String(host.prefix { $0 != ":" }) }

    struct Answer { var token: String, user = "", field = "" }
}

enum GlobalProtect {
    static let agent = "PAN GlobalProtect" // servers may refuse any other
    static let fields = ["prelogin-cookie", "portal-userauthcookie"]

    /// The server's sign-in page, or nil when it wants a name and password.
    static func page(_ host: String, gateway: Bool) async throws -> WebSignIn? {
        var request = URLRequest(url: URL(string: "https://\(host)/\(gateway ? "ssl-vpn" : "global-protect")/prelogin.esp")!, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.httpBody = Data("tmp=tmp&clientVer=4100&clientos=Mac&ipv6-support=yes".utf8)
        request.setValue(agent, forHTTPHeaderField: "User-Agent")
        let (data, _) = try await URLSession(configuration: .ephemeral).data(for: request)
        guard let xml = try? XMLDocument(data: data, options: .nodeLoadExternalEntitiesNever), xml.rootElement()?.name == "prelogin-response", xml.all("//status").first == "Success" else {
            throw CiscoError("\(host) does not look like a GlobalProtect server.")
        }
        guard let method = xml.all("//saml-auth-method").first, !method.isEmpty else { return nil }
        guard let text = xml.all("//saml-request").first.flatMap({ Data(base64Encoded: $0, options: .ignoreUnknownCharacters) }).map({ String(decoding: $0, as: UTF8.self) })
        else { throw CiscoError("The server sent an unreadable sign-in page.") }
        if method == "POST" { return WebSignIn(host: host, html: text) }
        guard let url = URL(string: text), url.scheme == "https" else { throw CiscoError("The server sent an unreadable sign-in page.") }
        return WebSignIn(host: host, start: url)
    }

    /// A portal hands out gateways, but a server can also be only a gateway.
    static func find(_ host: String) async throws -> (page: WebSignIn?, gateway: Bool) {
        do { return (try await page(host, gateway: false), false) } catch is CiscoError { return (try await page(host, gateway: true), true) }
    }

    /// Servers send the answer as headers, or as tags in a comment on the page.
    static func answer(_ value: (String) -> String?) -> WebSignIn.Answer? {
        guard let user = value("saml-username"), !user.isEmpty else { return nil }
        for field in fields { if let token = value(field), !token.isEmpty { return .init(token: token, user: user, field: field) } }
        return nil
    }

    static func tag(_ name: String, in page: String) -> String? {
        page.range(of: "(?<=<\(name)>)[^<\\n]+(?=</\(name)>)", options: .regularExpression).map { String(page[$0]) }
    }
}

enum Fortinet {
    /// A realm goes into addresses as it is, and may come from a shared presets file.
    static func escape(_ realm: String) -> String {
        realm.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "a"..."z").union(CharacterSet(charactersIn: "A"..."Z"))
            .union(CharacterSet(charactersIn: "0"..."9")).union(CharacterSet(charactersIn: "-._"))) ?? ""
    }

    static func page(_ server: CiscoServer) -> WebSignIn {
        let realm = server.group.map { "?realm=" + escape($0) } ?? ""
        return WebSignIn(host: server.host, start: URL(string: "https://\(server.host)/remote/saml/start\(realm)"), cookie: "SVPNCOOKIE", final: "https://\(server.host)/")
    }
}

/// Trades a password or a web sign-in for a session, using the bundled openconnect as this user, not as root.
@MainActor enum Openconnect {
    nonisolated static let program = Bundle.main.bundleURL.appending(path: "Contents/MacOS/openconnect")

    static func arguments(_ server: CiscoServer, user: String, field: String? = nil, gateway: Bool = false) -> [String] {
        var list = ["--authenticate", "--non-inter", "--passwd-on-stdin", "--no-external-auth", "--no-system-trust", "--cafile=/etc/ssl/cert.pem", "--user=\(user)"]
        switch server.kind {
        case .cisco: list += ["--protocol=anyconnect", "--useragent=\(Cisco.agent)"]
        case .globalprotect:
            list += ["--protocol=gp"]
            if let field { list += ["--usergroup=\(gateway ? "gateway" : "portal"):\(field)"] }
        case .fortinet: list += ["--protocol=fortinet"]
        }
        if let group = server.group { list += [server.kind == .fortinet ? "--usergroup=\(Fortinet.escape(group))" : "--authgroup=\(group)"] }
        return list + [server.host]
    }

    /// `answer` gets everything printed so far and the question at its end, such as a request for a one-time code.
    /// Returns nil when it does, because the user cancelled, and when its task is cancelled.
    static func session(_ arguments: [String], secret: String, program: URL = program,
                        answer: @escaping (_ log: String, _ prompt: String) async throws -> String?) async throws -> VPNSession? {
        let process = Process(), input = Pipe(), output = Pipe(), errors = Pipe()
        (process.executableURL, process.arguments) = (program, arguments)
        (process.standardInput, process.standardOutput, process.standardError) = (input, output, errors)
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) // answering a program that just quit must not end the app
        func write(_ text: String) throws {
            guard !text.contains(where: \.isNewline) else { throw CiscoError("That has a line break in it.") }
            try input.fileHandleForWriting.write(contentsOf: Data((text + "\n").utf8))
        }
        let (chunks, feed) = AsyncStream<Data>.makeStream()
        errors.fileHandleForReading.readabilityHandler = {
            let data = $0.availableData
            if data.isEmpty { $0.readabilityHandler = nil; feed.finish() } else { feed.yield(data) }
        }
        try process.run()
        var data = Data(), log = "", failure: Error?, cancelled = false, asking: Task<Void, Never>?
        do { try write(secret) } catch { failure = error; process.terminate() }
        // Cancelling has to end the program itself: it waits for a silent server for ever
        await withTaskCancellationHandler {
            for await chunk in chunks {
                asking?.cancel()
                data.append(chunk)
                log = String(decoding: data, as: UTF8.self)
                guard !log.hasSuffix("\n") else { continue }
                asking = Task {
                    // Questions have no mark of their own: they are lines that stay unfinished
                    try? await Task.sleep(for: .milliseconds(300))
                    guard !Task.isCancelled, process.isRunning else { return }
                    do {
                        if let text = try await answer(log, log.split(separator: "\n").last.map(String.init) ?? "") { try write(text) }
                        else { cancelled = true; process.terminate() }
                    } catch { failure = error; process.terminate() }
                }
            }
        } onCancel: { process.terminate() }
        if Task.isCancelled { cancelled = true; asking?.cancel() }
        await asking?.value
        process.waitUntilExit()
        if cancelled { return nil }
        if let failure { throw failure }
        let result = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        guard process.terminationStatus == 0, let found = parse(result) else { throw CiscoError(reason(log)) }
        return found
    }

    static func parse(_ output: String) -> VPNSession? {
        guard let token = output.firstMatch(of: #/(?m)^COOKIE='(.+)'$/#)?.1, let host = output.firstMatch(of: #/(?m)^CONNECT_URL='https://([^\/']+)/#)?.1 else { return nil }
        return VPNSession(host: host.hasSuffix(":443") ? String(host.dropLast(4)) : String(host), token: String(token))
    }

    static func reason(_ log: String) -> String {
        if log.contains("failed verification") { return "This Mac does not trust the server's certificate, so nothing was sent to it." }
        if log.contains("CSD hostscan") || log.contains("Cisco Secure Desktop") { return "This server checks your device with Cisco's own software, which Tailguard does not support." }
        if log.contains("SAML") { return "The gateway wants a different sign-in than its portal, which Tailguard does not support." }
        let last = log.split(separator: "\n").map(String.init).last { line in !(progress + ["Failed to complete auth", "Failed to obtain"]).contains(where: line.hasPrefix) }
        return "The sign-in did not work: \(last ?? "no reason given")"
    }

    /// The server's own words before a question, without openconnect's progress messages.
    static func message(_ log: String) -> String {
        let line = log.split(separator: "\n").dropLast().last.map(String.init) ?? ""
        return progress.contains(where: line.hasPrefix) ? "" : line
    }

    private static let progress = ["Connected to", "Got ", "SSL ", "POST ", "GET ", "Please select"]
}
