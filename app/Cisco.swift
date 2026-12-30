// Signs in to a Cisco VPN server the way Cisco Secure Client does and returns a session token for the helper.
// The exchange follows Scotty (https://github.com/Jabolol/scotty), MIT, Copyright (c) 2026 Javier R.
import AppKit
import WebKit

struct CiscoError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// The server the user picked, of any kind, saved in the app's preferences. Each session still needs a sign-in.
struct CiscoServer: Codable, Equatable {
    var type: VPNKind? // Cisco when missing, as in everything saved before there were others
    var kind: VPNKind { type ?? .cisco }
    var host: String // with its port, unless that is 443
    var hostname: String { String(host.prefix { $0 != ":" }) }
    var group: String?
    var groups: [String] = []

    /// Accepts a name or a pasted link. Keeps only the host and port.
    /// shortcut: port 443 only for Cisco, whose sign-in compares host names, lift it when someone's server needs that.
    init?(typed: String, type: VPNKind? = nil) {
        let text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URLComponents(string: text.contains("://") ? text : "https://" + text), [nil, 443].contains(url.port) || type?.beta == true,
              let host = url.host?.lowercased(),
              host.range(of: "^[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", options: .regularExpression) != nil
        else { return nil }
        self.host = host + (url.port.flatMap { $0 == 443 ? nil : ":\($0)" } ?? "")
        self.type = type
    }

    init(host: String, group: String?, type: VPNKind? = nil) { (self.host, self.group, self.type) = (host, group, type) }
}

/// A server the user listed in presets.json. Tailguard ships with none.
struct CiscoPreset: Codable, Equatable {
    var type: VPNKind? // Cisco when missing
    var name: String, host: String
    var group: String?
    var login: String? // the site whose login form may be filled in with a saved login

    static let file = URL.applicationSupportDirectory.appending(path: "Tailguard/presets.json")

    /// Cleans up what was typed, or says what is wrong with it.
    func checked() throws -> CiscoPreset {
        var preset = self
        preset.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !preset.name.isEmpty else { throw CiscoError("A preset needs a name.") }
        guard let host = CiscoServer(typed: host, type: type)?.host else { throw CiscoError("\(self.host) is not a server name.") }
        preset.host = host
        if let login {
            guard let site = CiscoServer(typed: login)?.host else { throw CiscoError("\(login) is not a site name.") }
            preset.login = site
        }
        return preset
    }

    static func load(_ file: URL = file) throws -> [CiscoPreset] {
        guard FileManager.default.fileExists(atPath: file.path) else { return [] }
        guard let presets = try? JSONDecoder().decode([CiscoPreset].self, from: Data(contentsOf: file)) else {
            throw CiscoError("presets.json is not valid. Each preset needs a name and a host, and a type of cisco, globalprotect or fortinet if it has one.")
        }
        do { return try presets.map { try $0.checked() } } catch { throw CiscoError("presets.json: \(error.localizedDescription)") }
    }

    static func save(_ presets: [CiscoPreset], to file: URL = file) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try encoder.encode(presets).write(to: file, options: .atomic)
    }
}

enum Cisco {
    static let agent = "AnyConnect-compatible OpenConnect VPN Agent v9.21"

    struct Challenge {
        let server: CiscoServer, opaque: String, login: URL, final: String, cookie: String
    }

    /// Asks the server for its groups and keeps the wanted one if it is there.
    static func groups(_ server: CiscoServer) async throws -> CiscoServer {
        var server = server
        let xml = try await post(server.host, hello(server.host, group: nil))
        server.groups = xml.all("//select[@name='group_list']/option")
        if server.group == nil || !server.groups.contains(server.group!) {
            server.group = xml.all("//select[@name='group_list']/option[@selected='true']").first ?? server.groups.first
        }
        return server
    }

    /// Nil when the server wants a name and password instead of a web page.
    static func challenge(_ server: CiscoServer) async throws -> Challenge? {
        try parseChallenge(try await post(server.host, hello(server.host, group: server.group)), server)
    }

    static func parseChallenge(_ xml: XMLDocument, _ server: CiscoServer) throws -> Challenge? {
        // Servers silently pick another group when they do not know the name
        if let group = server.group, let selected = xml.all("//select[@name='group_list']/option[@selected='true']").first, selected != group {
            throw CiscoError("The server no longer offers \(group). Choose another group.")
        }
        guard xml.all("//host-scan | //host-scan-ticket").isEmpty else {
            throw CiscoError("This server checks your device with Cisco's own software, which Tailguard does not support.")
        }
        guard !xml.all("//sso-v2-login").isEmpty else { return nil }
        guard let opaque = (try? xml.nodes(forXPath: "//opaque"))?.first?.xmlString,
              let login = xml.all("//sso-v2-login").first.flatMap(URL.init), let final = xml.all("//sso-v2-login-final").first,
              let cookie = xml.all("//sso-v2-token-cookie-name").first
        else { throw CiscoError("The server sent an unreadable sign-in page.") }
        guard [login, URL(string: final)].allSatisfy({ $0?.scheme == "https" && $0?.host?.lowercased() == server.host }) else {
            throw CiscoError("The server sent its sign-in to a different address.")
        }
        return Challenge(server: server, opaque: opaque, login: login, final: final, cookie: cookie)
    }

    /// Trades the token from the sign-in page for a VPN session.
    static func session(_ challenge: Challenge, token: String) async throws -> String {
        let xml = try await post(challenge.server.host, """
            <config-auth client="vpn" type="auth-reply" aggregate-auth-version="2"><version who="vpn">v9.21</version>\
            <device-id>mac-intel</device-id><session-token/><session-id/>\(challenge.opaque)\
            <auth><sso-token>\(escape(token))</sso-token></auth></config-auth>
            """)
        guard let session = xml.all("//session-token").first, !session.isEmpty else {
            throw CiscoError("The server refused the sign-in: \(xml.all("//auth/error").first ?? "no reason given")")
        }
        return session
    }

    private static func escape(_ text: String) -> String { CFXMLCreateStringByEscapingEntities(nil, text as CFString, nil) as String }

    private static func hello(_ host: String, group: String?) -> String {
        """
        <config-auth client="vpn" type="init" aggregate-auth-version="2"><version who="vpn">v9.21</version>\
        <device-id>mac-intel</device-id>\(group.map { "<group-select>\(escape($0))</group-select>" } ?? "")\
        <group-access>https://\(host)/</group-access>\
        <capabilities><auth-method>single-sign-on-v2</auth-method></capabilities></config-auth>
        """
    }

    private static func post(_ host: String, _ body: String) async throws -> XMLDocument {
        var request = URLRequest(url: URL(string: "https://\(host)/")!, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.httpBody = Data(("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + body).utf8)
        request.setValue(agent, forHTTPHeaderField: "User-Agent")
        request.setValue("1", forHTTPHeaderField: "X-Transcend-Version")
        request.setValue("1", forHTTPHeaderField: "X-Aggregate-Auth")
        let (data, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw CiscoError("The VPN server returned an error.") }
        guard let xml = try? XMLDocument(data: data, options: .nodeLoadExternalEntitiesNever), xml.rootElement()?.name == "config-auth" else {
            throw CiscoError("\(host) does not look like a Cisco VPN server.")
        }
        return xml
    }
}

extension XMLDocument {
    func all(_ xpath: String) -> [String] { ((try? nodes(forXPath: xpath)) ?? []).compactMap(\.stringValue) }
}

/// A login kept in this user's Keychain only if they choose to save it. Each one belongs to a single site, so
/// changing presets.json cannot send it to another.
struct SavedLogin: Equatable {
    var user: String, password: String

    private static func item(_ site: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "Tailguard login for \(site)"]
    }

    /// Does not read the password, so macOS never asks for permission.
    static func exists(_ site: String) -> Bool { SecItemCopyMatching(item(site) as CFDictionary, nil) == errSecSuccess }

    static func load(_ site: String) -> SavedLogin? {
        var found: CFTypeRef?
        let query = item(site).merging([kSecReturnAttributes: true, kSecReturnData: true]) { $1 }
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let found = found as? [CFString: Any],
              let user = found[kSecAttrAccount] as? String, let data = found[kSecValueData] as? Data else { return nil }
        return SavedLogin(user: user, password: String(decoding: data, as: UTF8.self))
    }

    func save(_ site: String) throws {
        Self.forget(site)
        let status = SecItemAdd(Self.item(site).merging([kSecAttrAccount: user, kSecValueData: Data(password.utf8)]) { $1 } as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw CiscoError("The login was not saved: \(SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)")")
        }
    }

    static func forget(_ site: String) { SecItemDelete(item(site) as CFDictionary) }
}

/// The server's own login page in a window, for servers that cannot hand a sign-in back from a normal browser.
/// Many ask for the password every time, so this can fill in a saved login on the site a preset names.
/// shortcut: only pages with the name and password in one form, handle the steps apart when someone's login has two.
@MainActor final class CiscoWindow: NSObject, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    static let form = """
        const password = document.querySelector('input[type=password]'), form = password && password.form;
        const user = form && [...form.elements].find(e => ['text', 'email'].includes(e.type));
        """
    private let site: String? // where logins may be read and filled in
    private let page: WebSignIn
    private let web = WKWebView(frame: NSRect(x: 0, y: 0, width: 480, height: 680))
    private let window: NSWindow
    private var result: CheckedContinuation<WebSignIn.Answer?, Error>?
    private let saved: SavedLogin?
    private var filled = false
    private var typed: SavedLogin?

    init(_ page: WebSignIn, site: String?) {
        self.page = page
        self.site = site
        saved = site.flatMap(SavedLogin.load)
        window = NSWindow(contentRect: web.frame, styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        super.init()
        window.title = "Sign in to \(page.host)"
        window.isReleasedWhenClosed = false
        window.contentView = web
        window.delegate = self
        web.navigationDelegate = self
        if page.cookie == nil { web.customUserAgent = GlobalProtect.agent }
        guard site != nil else { return }
        // A separate content world, so the page cannot see or call any of this
        let scripts = web.configuration.userContentController
        scripts.add(self, contentWorld: .defaultClient, name: "login")
        scripts.addUserScript(WKUserScript(source: Self.form + """
            if (form && user && password) form.addEventListener('submit', () =>
                webkit.messageHandlers.login.postMessage([user.value, password.value]));
            """, injectionTime: .atDocumentEnd, forMainFrameOnly: true, in: .defaultClient))
    }

    func userContentController(_: WKUserContentController, didReceive message: WKScriptMessage) {
        let origin = message.frameInfo.securityOrigin
        guard origin.host == site, origin.protocol == "https", let v = message.body as? [String], v.count == 2 else { return }
        typed = SavedLogin(user: v[0], password: v[1])
    }

    /// Only once the server has accepted the login, and only if it is new.
    func offerToSave() throws {
        guard let site, let typed, typed != saved else { return }
        let alert = NSAlert()
        alert.messageText = "Save your login for \(site)?"
        alert.informativeText = "Tailguard will keep it in your Keychain and sign in for you, leaving only any second step to you. The key button in Settings > Special removes it."
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Not Now")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn { try typed.save(site) }
    }

    func close() { window.close() }

    /// Returns nil when the window is closed.
    func answer() async throws -> WebSignIn.Answer? {
        for old in await answers() { await web.configuration.websiteDataStore.httpCookieStore.deleteCookie(old) }
        try Task.checkCancellation()
        return try await withCheckedThrowingContinuation {
            result = $0
            if let start = page.start { web.load(URLRequest(url: start)) }
            else { web.loadHTMLString(page.html ?? "", baseURL: URL(string: "https://\(page.host)/")) }
            window.center()
            NSApp.activate(ignoringOtherApps: true)
            window.makeKeyAndOrderFront(nil)
        }
    }

    /// The server's own cookies with the answer. The store also has those of every other server.
    private func answers() async -> [HTTPCookie] {
        await web.configuration.websiteDataStore.httpCookieStore.allCookies().filter {
            $0.name == page.cookie && page.hostname == $0.domain.trimmingPrefix(".").lowercased()
        }
    }

    private func finish(_ answer: Result<WebSignIn.Answer?, Error>) {
        web.configuration.userContentController.removeAllScriptMessageHandlers() // it keeps this object alive
        result?.resume(with: answer)
        result = nil
    }

    func windowWillClose(_: Notification) { finish(.success(nil)) }

    func webView(_: WKWebView, decidePolicyFor navigation: WKNavigationResponse) async -> WKNavigationResponsePolicy {
        if page.cookie == nil, navigation.isForMainFrame, let response = navigation.response as? HTTPURLResponse {
            found(GlobalProtect.answer { response.value(forHTTPHeaderField: $0) }, at: response.url)
        }
        return .allow
    }

    private func found(_ answer: WebSignIn.Answer?, at url: URL?) {
        guard result != nil, let answer, let url else { return }
        guard url.scheme == "https", url.host()?.lowercased() == page.hostname else {
            finish(.failure(CiscoError("The sign-in ended at \(url.host() ?? "another address") instead of \(page.host). Try that as the server.")))
            return window.close()
        }
        finish(.success(answer))
        window.close()
    }

    func webView(_ web: WKWebView, didFinish _: WKNavigation!) {
        fill()
        guard web.url?.absoluteString.hasPrefix(page.final) == true else { return }
        Task {
            if page.cookie == nil {
                guard let html = try? await web.evaluateJavaScript("document.documentElement.outerHTML") as? String else { return }
                return found(GlobalProtect.answer { GlobalProtect.tag($0, in: html) }, at: web.url)
            }
            let cookies = await answers()
            guard let token = cookies.first(where: { !$0.value.isEmpty })?.value else { return }
            for cookie in cookies { await web.configuration.websiteDataStore.httpCookieStore.deleteCookie(cookie) } // it can be the session itself
            finish(.success(.init(token: token)))
            window.close()
        }
    }

    /// Submits a saved login once. If the form comes back, the login was wrong and the user types it.
    private func fill() {
        guard let saved, !filled, web.url?.scheme == "https", web.url?.host == site else { return }
        Task {
            let done = try? await web.callAsyncJavaScript(Self.form + """
                if (!form || !user || !password || new URL(form.action).origin !== location.origin) return false;
                user.value = name;
                password.value = secret;
                for (const field of [user, password]) field.dispatchEvent(new Event('input', { bubbles: true }));
                form.requestSubmit([...form.elements].find(e => e.type === 'submit'));
                return true;
                """, arguments: ["name": saved.user, "secret": saved.password], contentWorld: .defaultClient)
            if done as? Bool == true { filled = true }
        }
    }
}
