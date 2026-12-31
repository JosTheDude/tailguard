// Renders the popover and the preset editor with sample data, for checking layout and for docs/. Run scripts/snapshot.sh.
// The settings window itself is missing, because macOS only draws its sidebar on a real screen.
import SwiftUI

@main @MainActor struct Snapshot {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        precondition(Client.newer("0.10.0", than: "0.9.1") == "0.10.0")
        precondition(Client.newer("0.3.0", than: "0.3.0") == nil && Client.newer("0.2.9", than: "0.3.0") == nil && Client.newer(nil, than: "0.3.0") == nil)
        precondition(Client.newer("0.4.0", than: "0.4.0-beta.1") == "0.4.0" && Client.newer("0.3.0", than: "0.4.0-beta.1") == nil)
        precondition(Client.newer("0.4.0-beta.10", than: "0.4.0-beta.9") != nil && Client.newer("0.4.0-beta.3", than: "0.4.0-beta.3") == nil)
        precondition(Client.newer("0.4.0-beta.3", than: "0.4.0") == nil && Client.newer("0.4.0-beta.1", than: "0.3.1") != nil)
        let link = "href=\"https://github.com/JosTheDude/tailguard/releases/tag/v"
        precondition(Client.newest(inFeed: "\(link)0.3.1\"/> \(link)0.4.0-beta.3\"/> \(link)0.4.0-beta.2\"/> href=&quot;https://github.com/JosTheDude/tailguard/releases/tag/v9.0&quot;") == "0.4.0-beta.3")
        precondition(Client.newest(inFeed: "\(link)0.4.0-beta.3\"/> \(link)0.4.0\"/>") == "0.4.0" && Client.newest(inFeed: "") == nil)
        precondition(Client.updateCommand("0.5.0-beta.1", cask: "tailguard").contains("tailguard@beta") && Client.updateCommand("0.5.0", cask: "tailguard").hasSuffix("--cask tailguard"))
        precondition(CiscoServer(typed: "https://VPN.example.edu/x", type: .cisco)?.host == "vpn.example.edu" && CiscoServer(typed: "vpn.example.edu:10443") == nil)
        precondition(CiscoServer(typed: "vpn.example.edu:10443", type: .fortinet)?.host == "vpn.example.edu:10443")
        let old = try! JSONDecoder().decode(CiscoServer.self, from: Data(#"{"host":"vpn.example.edu","groups":[]}"#.utf8)) // saved before 0.5
        precondition(old.kind == .cisco)
        precondition(Fortinet.escape("a b&c\r\n") == "a%20b%26c%0D%0A")
        let session = Openconnect.parse("COOKIE='authcookie=a'b&user=s'\nHOST='192.0.2.1'\nCONNECT_URL='https://gw.example.edu:443/x'\n")
        precondition(session?.token == "authcookie=a'b&user=s" && session?.host == "gw.example.edu")
        precondition(GlobalProtect.answer { GlobalProtect.tag($0, in: "<!-- <saml-username>sam</saml-username><prelogin-cookie>abc=</prelogin-cookie> -->") }?.token == "abc=")
        precondition(["io.tailscale.ipn.macsys", "com.windscribe.client", "com.wireguard.macos", "net.mullvad.vpn"].allSatisfy(OtherVPNApps.matches))
        precondition(!["io.github.josthedude.Tailguard", "dev.warp.Warp-Stable", "com.cisco.webex.meetings"].contains(where: OtherVPNApps.matches))
        // Which tools are shown
        precondition(Tool.chosen(nil, used: []) == Tool.original && Tool.chosen(nil, used: [.warp]) == [.warp])
        precondition(Tool.chosen([], used: [.warp]) == [] && Tool.chosen(["openvpn", "gone"], used: [.warp]) == [.openvpn])
        var slot = Status()
        slot.wireguard = true
        precondition(slot.on == [.wireguard] && slot.down == [.wireguard])
        slot.warpActive = true; slot.warp = true; slot.wireguardUp = true; slot.fullTunnel = true
        precondition(slot.on == [.warp] && slot.used == [.warp] && slot.down == [] && slot.carrier == "Cloudflare WARP")
        slot.state = "connected"
        precondition(slot.detail == "Public traffic leaves through WARP. Privacy mode is off.")
        slot.openvpn = true; slot.state = "partial"
        precondition(slot.detail == "OpenVPN is not up. See below.")
        precondition(Client.profileName(URL(filePath: "/x/sam@vpn.example.edu.ovpn"), .openvpn) == "sam-vpn.example.edu" && Client.profileName(URL(filePath: "/x/@@.ovpn"), .openvpn) == "Profile")
        precondition(Client.profileName(URL(filePath: "/x/Cloudflare WARP.conf"), .wireguard) == "Cloudflare WARP (WireGuard)" && Client.profileName(URL(filePath: "/x/a.conf"), .warp) == "Cloudflare WARP")
        precondition(Client.profileName(URL(filePath: "/x/Zu\u{0308}rich.conf"), .wireguard).unicodeScalars.count == 6) // accents as one character, which the helper takes
        // What turning tools off does to internet traffic
        var leaving = Status()
        leaving.exitNode = "h"
        precondition(leaving.warning(leaving: [.tailscale]).contains("normal connection") && leaving.warning(leaving: [.openvpn]).isEmpty)
        leaving.privacy = true
        precondition(leaving.warning(leaving: [.tailscale]).contains("block") && slot.warning(leaving: [.warp]).contains("normal connection"))
        UserDefaults.standard.set(true, forKey: Telemetry.noticedKey) // this program has preferences of its own, not the app's
        let new = Client()
        new.savedTools = nil
        (new.server, new.helper, new.status.version) = (nil, .ready, Client.bundledVersion)
        precondition(new.isNew)
        new.status.profiles = ["New York"]
        precondition(!new.isNew)
        new.status.profiles = []; new.status.version = "0.1.0"
        precondition(!new.isNew)
        new.status.version = Client.bundledVersion
        // What is there already is kept as the pick, and the original three once setup was closed without one
        let defaults = UserDefaults.standard
        defaults.set(false, forKey: "setupSeen")
        new.keepTools()
        precondition(new.savedTools == nil)
        new.status.openvpnProfiles = [OpenVPNProfile(name: "homelab")]
        new.keepTools()
        new.status.openvpnProfiles = []
        precondition(new.tools == [.openvpn])
        new.savedTools = nil; new.status.version = "0.1.0"
        defaults.set(true, forKey: "setupSeen")
        new.keepTools()
        precondition(new.savedTools == nil) // an old helper may not have said everything
        new.status.version = Client.bundledVersion
        new.keepTools()
        precondition(Set(new.tools) == Tool.original)
        new.savedTools = nil
        // Setup: which tools have nothing left to do
        precondition(!new.isSetUp(.tailscale) && !new.isSetUp(.wireguard))
        new.status.wireguard = true; new.status.accounts = [Account(id: "1")]
        precondition(!new.isSetUp(.tailscale) && !new.isSetUp(.wireguard))
        new.status.accounts[0].login = "sam@example.com"; new.status.profiles = ["New York"]
        precondition(new.isSetUp(.tailscale) && new.isSetUp(.wireguard))
        new.status = Status(); new.status.version = Client.bundledVersion
        var registered = Status()
        registered.warp = true
        precondition(registered.warpWorks && !Status().warpWorks) // imported, and still off
        registered.warpActive = true; registered.wireguard = true
        precondition(!registered.warpWorks)
        registered.wireguardUp = true
        precondition(registered.warpWorks)
        // A good file after a bad one does not hide what was wrong
        new.importing = ["bad.conf", "good.conf"]
        new.imported("not a config")
        precondition(new.busy)
        new.imported(nil)
        precondition(!new.busy && new.error == "bad.conf: not a config")
        new.error = nil
        var up = Status()
        up.version = Client.bundledVersion
        up.state = "connected"
        up.wireguard = true; up.wireguardUp = true; up.fullTunnel = true
        up.tailscale = true; up.tailscaleState = "Running"; up.tailnet = "example.com"; up.selfIP = "100.101.102.103"
        up.accounts = [Account(id: "1", tailnet: "example.com", login: "sam@example.com", on: true, state: "Running", ip: "100.101.102.103"),
                       Account(id: "2", tailnet: "sam.much-longer-name@mail.example.org", login: "sam.much-longer-name@mail.example.org")]; up.account = "1"
        up.privacy = true; up.privacyActive = true; up.lan = true; up.reconnect = true
        up.cisco = true; up.ciscoUp = true; up.ciscoIP = "172.19.1.2"
        up.profiles = ["New York", "Toronto"]; up.active = "New York"
        up.devices = [Device(id: "h", name: "homelab", host: "homelab.example.ts.net", ip: "100.64.1.2", online: true, exit: true),
                      Device(name: "nas", host: "nas.example.ts.net", ip: "100.64.1.3", online: true),
                      Device(name: "old-laptop", host: "old-laptop.example.ts.net", ip: "100.64.1.4")]
        var blocked = up
        blocked.state = "blocked"; blocked.wireguardUp = false; blocked.wireguardError = "the VPN server is not responding"
        blocked.cisco = false; blocked.ciscoUp = false
        var fresh = Status()
        fresh.version = Client.bundledVersion; fresh.tailscale = true; fresh.tailscaleState = "NeedsLogin"; fresh.state = "partial"
        var adding = up
        adding.severalTailnets = true; adding.accounts.append(Account(id: "3", on: true, state: "NeedsLogin")); adding.state = "partial"
        var second = up
        second.severalTailnets = true; second.accounts[1].on = true; second.accounts[1].state = "Running"; second.accounts[1].ip = "100.70.1.1"
        second.devices += [Device(id: "x", name: "build-box", host: "build-box.example.org", ip: "100.70.1.2", online: true, tailnet: "2"),
                           Device(id: "y", name: "printer", host: "printer.example.org", ip: "100.64.1.3", online: true, tailnet: "2", clash: true)]
        for i in 0..<3 { second.devices[i].tailnet = "1" }
        var exit = up
        exit.wireguard = false; exit.wireguardUp = false; exit.exitNode = "h"; exit.exitUp = true
        var warp = up
        warp.warp = true; warp.warpActive = true
        warp.openvpn = true; warp.openvpnUp = true; warp.openvpnIP = "10.8.0.6"; warp.openvpnActive = "homelab"
        warp.openvpnProfiles = [OpenVPNProfile(name: "homelab", host: "vpn.example.org", login: true)]
        var signing = warp
        signing.tailscale = false; signing.cisco = false; signing.ciscoUp = false; signing.openvpnUp = false; signing.openvpnURL = "https://vpn.example.org/login"; signing.state = "partial"; signing.wireguard = false; signing.wireguardUp = false; signing.privacy = false; signing.privacyActive = false
        var asking = signing
        asking.openvpnURL = ""; asking.openvpnQuestion = "Enter your one-time code"
        let out = CommandLine.arguments[1]
        let editor = NSHostingView(rootView: PresetEditor(preset: CiscoPreset(name: "Example University", host: "vpn.example.edu", group: "Students", login: "login.example.edu"), isNew: false) { _ in }.background(Color(nsColor: .windowBackgroundColor)))
        editor.frame.size = editor.fittingSize
        save(editor, "\(out)/preset-editor.png")
        let panes = Client()
        panes.helper = .ready; panes.savedTools = ["warp", "openvpn"]; panes.status.version = Client.bundledVersion
        panes.status.openvpnProfiles = [OpenVPNProfile(name: "homelab"), OpenVPNProfile(name: "Example University")]; panes.status.openvpnActive = "homelab"
        for (name, pane, height) in [("tools", AnyView(ToolsPane(client: panes)), 420.0), ("warp", AnyView(WARPPane(client: panes)), 220), ("openvpn", AnyView(OpenVPNPane(client: panes)), 220), ("general", AnyView(GeneralPane(client: panes)), 900)] {
            let view = NSHostingView(rootView: pane.formStyle(.grouped).background(Color(nsColor: .windowBackgroundColor)))
            view.frame.size = NSSize(width: 500, height: height)
            save(view, "\(out)/pane-\(name).png")
        }
        app.applicationIconImage = NSImage(contentsOfFile: "Resources/AppIcon.icns")
        new.helper = .missing
        let some: Set<Tool> = [.warp, .tailscale, .openvpn]
        let all = Set(Tool.allCases)
        var warpDown = Status(), tailscaleDown = Status(), halfway = Status()
        warpDown.warp = true; warpDown.warpActive = true; warpDown.wireguard = true; warpDown.wireguardError = "the VPN server is not responding"
        tailscaleDown.tailscale = true; tailscaleDown.tailscaleError = "tailscaled did not start: exit status 1"
        halfway.warp = true; halfway.accounts = [Account(id: "1", login: "sam@example.com")]
        let states = ["warp-failed": warpDown, "tailscale-failed": tailscaleDown, "done-warp-failed": warpDown, "openvpn": halfway]
        for (name, page, picked, dark) in [("welcome", Setup.Page.welcome, Set<Tool>(), false), ("tools", .tools, some, false), ("tools-dark", .tools, some, true), ("tools-none", .tools, [], false),
                                           ("helper", .helper, some, false), ("warp", .tool(.warp), some, false), ("tailscale", .tool(.tailscale), some, true), ("special", .tool(.special), [.special], false),
                                           ("openvpn", .tool(.openvpn), some, false), ("done", .done, some, false), ("done-dark", .done, some, true),
                                           ("warp-failed", .tool(.warp), some, false), ("tailscale-failed", .tool(.tailscale), some, false), ("done-warp-failed", .done, some, false),
                                           ("done-1-sent", .done, [.warp], false), ("done-5-sent", .done, all, false), ("done-5-sent-dark", .done, all, true)] {
            new.status = states[name] ?? Status()
            new.savedTools = name.contains("-5-") ? Tool.allCases.map(\.rawValue) : name.contains("-1-") ? ["warp"] : nil
            let view = NSHostingView(rootView: Setup(client: new, finish: {}, raise: {}, page: page, picked: picked, steps: Tool.allCases.filter(picked.contains), sentOpen: name.contains("sent")).environment(\.controlActiveState, .key))
            view.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            view.frame.size = view.fittingSize
            let window = NSWindow(contentRect: view.frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.appearance = view.appearance
            window.contentView = view
            RunLoop.main.run(until: .now + 1.3) // the lanes draw in first
            save(view, "\(out)/setup-\(name).png")
        }
        for (name, status, dark) in [("connected", up, false), ("connected-dark", up, true),
                                               ("blocked", blocked, true), ("first-run", fresh, false), ("devices", up, false),
                                               ("adding-tailnet", adding, false), ("second-tailnet", second, false), ("exit-node", exit, false), ("update", up, false), ("fortinet", up, false),
                                               ("all-tools", warp, false), ("all-tools-dark", warp, true), ("two-tools", signing, false), ("no-tools", Status(), false), ("question", asking, false), ("old-helper", Status(), false), ("stats-notice", up, false), ("stats-notice-dark", up, true)] {
            UserDefaults.standard.set(name == "devices" || name == "second-tailnet", forKey: "showDevices")
            UserDefaults.standard.set(!name.hasPrefix("stats"), forKey: Telemetry.noticedKey)
            let client = Client()
            client.savedTools = name.hasPrefix("all") ? Tool.allCases.map(\.rawValue) : name == "no-tools" ? [] : name == "two-tools" || name == "question" ? ["openvpn", "warp"] : nil
            client.status = status
            client.status.version = Client.bundledVersion
            client.helper = .ready
            client.publicIP = "203.0.113.24"
            client.update = name == "update" ? "0.4.0-beta.10" : nil
            var server = CiscoServer(host: "vpn.example.edu", group: "Students")
            server.groups = ["Staff", "Students"]
            if name == "fortinet" { server = CiscoServer(host: "vpn.example.edu:10443", group: nil, type: .fortinet) }
            client.server = name == "first-run" ? nil : server
            let view = NSHostingView(rootView: Popover(client: client).environment(\.controlActiveState, .key).background(Color(nsColor: .windowBackgroundColor))
                .clipShape(.rect(cornerRadius: 14)))
            view.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            view.frame.size = view.fittingSize
            let window = NSWindow(contentRect: view.frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.appearance = view.appearance
            window.isOpaque = false; window.backgroundColor = .clear
            window.contentView = view
            RunLoop.main.run(until: .now + 0.4)
            client.status = status; client.status.version = name == "old-helper" ? "0.1.0" : Client.bundledVersion; client.helper = .ready; client.publicIP = "203.0.113.24"
            RunLoop.main.run(until: .now + 0.2)
            view.frame.size = view.fittingSize
            save(view, "\(out)/\(name).png")
            if name == "stats-notice" { // gone once statistics are off
                let height = view.fittingSize.height
                defaults.set(false, forKey: Telemetry.key)
                RunLoop.main.run(until: .now + 0.4)
                precondition(view.fittingSize.height < height)
                defaults.removeObject(forKey: Telemetry.key)
            }
        }
    }

    static func save(_ view: NSView, _ path: String) {
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: .now + 0.4)
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(view.bounds.width * 2), pixelsHigh: Int(view.bounds.height * 2),
                                   bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                   colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        rep.size = view.bounds.size
        view.cacheDisplay(in: view.bounds, to: rep)
        try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: path))
    }
}
