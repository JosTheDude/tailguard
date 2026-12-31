import SwiftUI

extension Status {
    var symbol: String {
        switch state {
        case "connected": "checkmark.shield.fill"
        case "partial": "shield.lefthalf.filled"
        case "reconnecting": "shield"
        case "blocked": "xmark.shield.fill"
        default: "shield.slash"
        }
    }
    var title: String {
        switch state {
        case "connected": "Connected"
        case "partial": "Partly connected"
        case "reconnecting": "Connecting…"
        case "blocked": "Blocked"
        default: "Off"
        }
    }
    var detail: String {
        if !privacyError.isEmpty { return "Privacy mode is not working: \(privacyError)." }
        let vpn = warpActive ? "WARP" : "WireGuard", down = down.map { $0 == .warp ? "WARP" : $0 == .special ? "Your \($0.title) VPN" : $0.title }
        switch state {
        case "connected" where exitUp: return privacyActive ? "Public traffic can only leave through \(exitName)." : "Public traffic leaves through \(exitName). Privacy mode is off."
        case "connected" where wireguardUp && fullTunnel: return privacyActive ? "Public traffic can only leave through \(vpn)." : "Public traffic leaves through \(vpn). Privacy mode is off."
        case "connected": return "Everything you turned on works. Public traffic uses your normal connection."
        case "blocked" where !exitNode.isEmpty: return "Privacy mode is blocking public traffic because the exit node is not working."
        case "blocked" where wireguardUp && !fullTunnel: return "Privacy mode is blocking public traffic because this profile does not carry it."
        case "blocked": return "Privacy mode is blocking public traffic because \(wireguard ? "\(vpn) is not up" : "nothing is on to carry it")."
        case "reconnecting" where !wireguard || wireguardUp: return "Starting \(down.formatted(.list(type: .and)))."
        case "reconnecting": return privacyActive ? "Public traffic is blocked until \(vpn) is up." : "Public traffic may use your normal connection."
        case "partial" where !exitNode.isEmpty && !exitUp: return "The exit node is not working, so public traffic may fail or use your normal connection."
        case "partial" where down.isEmpty && extras.contains { $0.state != "Running" }: return "Not every tailnet is up. See below."
        case "partial" where !down.isEmpty: return "\(down.formatted(.list(type: .and))) \(down.count == 1 ? "is" : "are") not up. See below."
        case "partial": return "Something needs your attention below."
        default: return "Your network is untouched."
        }
    }
    var tint: Color {
        switch state {
        case "connected": .green
        case "blocked": .red
        case "off": .secondary
        default: .orange
        }
    }
}

struct Popover: View {
    @ObservedObject var client: Client
    @AppStorage(Telemetry.noticedKey) private var noticed = false
    @AppStorage(Telemetry.key) private var share = true

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if client.helper == .missing {
                Text("Tailguard is not set up yet").font(.headline)
                Button("Set Up Tailguard…") { client.openSetup() }.buttonStyle(.borderedProminent)
            } else {
                Header(client: client)
                if client.helperOutdated {
                    Button("Update Helper…") { client.helperCommand("install") }
                }
                if client.helper == .connecting {
                    Button("Reinstall Helper…") { client.helperCommand("install") }.disabled(client.busy)
                }
                if client.helper == .ready && !client.helperOutdated && !noticed && share && Telemetry.isOffered { StatsNotice(tools: client.tools) }
                if !client.helperUnreadable { // its switches could not work
                    ForEach(client.tools) { tool in
                        Divider()
                        switch tool {
                        case .wireguard: WireGuardSection(client: client)
                        case .warp: WARPSection(client: client)
                        case .tailscale: TailscaleSection(client: client)
                        case .openvpn: OpenVPNSection(client: client)
                        case .special: CiscoSection(client: client)
                        }
                    }
                    Divider()
                    ToolsRow(client: client)
                }
            }
            if let error = client.error {
                Label(error, systemImage: "exclamationmark.triangle").font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            if let update = client.update {
                HStack {
                    Text("Tailguard \(update) is available").foregroundStyle(.secondary)
                    Spacer()
                    Button("How to Update…") { client.showUpdate() }.controlSize(.small)
                }
                .font(.callout)
            }
            Footer(client: client)
        }
        .padding(14)
        .frame(width: 320)
    }
}

struct Header: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status, ready = client.helper == .ready
        let unknown = client.helperUnreadable
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: ready ? s.symbol : "shield.slash").font(.title2).foregroundStyle(ready ? s.tint : .secondary)
                .frame(width: 26).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(unknown ? "The helper is out of date" : ready ? s.title : "Waiting for the helper…").font(.headline)
                if ready {
                    Text(unknown ? "Update the helper to see your connections." : s.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if ready && s.state == "blocked" {
                    Button("Turn Off Privacy Mode") { client.set("privacy", false) }.padding(.top, 4)
                }
            }
            Spacer(minLength: 0)
            if client.busy { ProgressView().controlSize(.small) }
        }
    }
}

/// The way back to the choice of tools.
struct ToolsRow: View {
    @ObservedObject var client: Client
    private var others: [Tool] { Tool.allCases.filter { !client.tools.contains($0) } }
    var body: some View {
        Button { client.openSettings(.tools) } label: {
            HStack(spacing: 6) {
                Text(client.tools.isEmpty ? "Choose your tools" : "Tools").foregroundStyle(client.tools.isEmpty ? .primary : .secondary)
                Spacer()
                HStack(spacing: 4) { ForEach(others) { Tile(pane: $0.pane, size: 16).opacity(0.6) } }
                Text("Edit")
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            .font(.callout).contentShape(.rect)
        }
        .buttonStyle(Springy()).accessibilityLabel("Choose your tools")
    }
}

struct Row: View {
    let title: String
    var beta = false
    let value: Bool
    @ObservedObject var client: Client
    let set: (Bool) -> Void
    var body: some View {
        HStack(spacing: 6) {
            Text(title)
            if beta { BetaPill() }
            Spacer()
            Toggle(title, isOn: Binding(get: { value }, set: set))
                .toggleStyle(.switch).labelsHidden().controlSize(.small)
        }
        .disabled(client.helper != .ready)
    }
}

/// Marks a feature that is new and not fully tested. Goes after its name.
struct BetaPill: View {
    var body: some View {
        Text("Beta").font(.caption2.weight(.semibold)).foregroundStyle(.tint)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(.tint.opacity(0.15), in: .capsule)
            .help("New and not fully tested")
    }
}

struct Fact: View {
    let label: String, value: String
    var body: some View {
        HStack {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value).monospacedDigit().textSelection(.enabled).lineLimit(1).truncationMode(.middle)
        }
        .font(.callout)
    }
}

struct WireGuardSection: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status, on = s.on.contains(.wireguard)
        VStack(alignment: .leading, spacing: 8) {
            Row(title: "WireGuard", value: on, client: client) { client.set("wireguard", $0) }.font(.headline)
                .disabled(s.profiles.isEmpty && !on)
            if s.profiles.isEmpty {
                Button("Import Profile…") { client.importProfiles() }.disabled(client.helper != .ready)
            } else {
                HStack {
                    Text("Location").foregroundStyle(.secondary)
                    Spacer()
                    Menu(s.active.isEmpty ? "Choose…" : s.active.shortened) {
                        ForEach(s.profiles, id: \.self) { name in
                            Button(name) { client.send("profile", name: name) }
                        }
                        Divider()
                        Button("Import Profile…") { client.importProfiles() }
                        Button("Manage Profiles…") { client.openSettings(.wireguard) }
                    }
                    .fixedSize()
                }
                .font(.callout)
            }
            Carrier(client: client, on: on, other: .warp)
        }
    }
}

/// What WireGuard and WARP have in common: only one of them, or an exit node, carries public traffic.
struct Carrier: View {
    @ObservedObject var client: Client
    let on: Bool, other: Tool
    var body: some View {
        let s = client.status
        Group {
            if !on && s.on.contains(other) {
                Text("Turning this on turns off \(other == .warp ? "WARP" : other.title).").foregroundStyle(.secondary)
            } else if !on && !s.exitNode.isEmpty && (s.fullTunnel || other == .wireguard) {
                Text("Turning this on turns off the exit node.").foregroundStyle(.secondary)
            }
            if on && s.wireguardUp && s.fullTunnel { Fact(label: "Public IP", value: client.publicIP ?? "Checking…") }
            if on && !s.wireguardError.isEmpty { Text(s.wireguardError.sentence).foregroundStyle(.secondary) }
        }
        .font(.callout).fixedSize(horizontal: false, vertical: true)
    }
}

struct WARPSection: View {
    @ObservedObject var client: Client
    var body: some View {
        let on = client.status.on.contains(.warp)
        VStack(alignment: .leading, spacing: 8) {
            Row(title: "Cloudflare WARP", beta: true, value: on, client: client) { client.setWARP($0) }.font(.headline)
            Carrier(client: client, on: on, other: .wireguard)
        }
    }
}

struct OpenVPNSection: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status
        VStack(alignment: .leading, spacing: 8) {
            Row(title: "OpenVPN", beta: true, value: s.openvpn, client: client) { client.setOpenVPN($0) }.font(.headline)
            if s.openvpnProfiles.isEmpty {
                Button("Import Profile…") { client.importProfiles(.openvpn) }.disabled(client.helper != .ready)
            } else {
                HStack {
                    Text("Profile").foregroundStyle(.secondary)
                    Spacer()
                    Menu(s.openvpnActive.isEmpty ? "Choose…" : s.openvpnActive.shortened) {
                        ForEach(s.openvpnProfiles, id: \.name) { p in Button(p.name) { client.send("openvpn-profile", name: p.name) } }
                        Divider()
                        Button("Import Profile…") { client.importProfiles(.openvpn) }
                        Button("Manage Profiles…") { client.openSettings(.openvpn) }
                    }
                    .fixedSize()
                }
                .font(.callout)
            }
            if !s.openvpnQuestion.isEmpty {
                HStack {
                    Text("The server has a question for you.").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Answer…") { client.askOpenVPN(s.openvpnQuestion) }.controlSize(.small)
                }
                .font(.callout)
            } else if s.openvpnUp {
                Fact(label: "VPN IP", value: s.openvpnIP)
            } else if !s.openvpnURL.isEmpty {
                HStack {
                    Text("Sign in on the page in your browser.").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Open Again") { client.openOpenVPNPage() }.controlSize(.small)
                }
                .font(.callout)
            } else if !s.openvpnError.isEmpty {
                Text(s.openvpnError.sentence).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else if s.openvpn {
                Text("Connecting…").font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

struct TailscaleSection: View {
    @ObservedObject var client: Client
    @AppStorage("showDevices") private var showDevices = false
    var body: some View {
        let s = client.status
        VStack(alignment: .leading, spacing: 8) {
            Row(title: "Tailscale", value: s.tailscale, client: client) { client.set("tailscale", $0) }.font(.headline)
            if !s.tailscaleError.isEmpty {
                Text(s.tailscaleError.sentence).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if !s.accounts.isEmpty {
                HStack {
                    Text(s.extras.isEmpty ? "Tailnet" : "Tailnets").foregroundStyle(.secondary)
                    Spacer()
                    Menu(s.extras.isEmpty ? (s.accounts.first { $0.id == s.account }?.name ?? "Choose…").shortened : "\(s.extras.count + 1) on") {
                        ForEach(s.accounts.filter { !$0.login.isEmpty }, id: \.id) { a in
                            Toggle(a.title, isOn: Binding(get: { a.on }, set: { client.turnAccount(a.id, on: $0) }))
                                .disabled(a.on && s.extras.isEmpty) // the last one goes off with Tailscale itself
                        }
                        Divider()
                        Button("Add Tailnet…") { client.addAccount() }.disabled(s.tailscaleState.isEmpty)
                        Button("Manage Tailnets…") { client.openSettings(.tailscale) }
                    }
                    .fixedSize()
                }
                .font(.callout)
            }
            ForEach(s.extras.filter { $0.state != "Running" }, id: \.id) { a in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(a.name).lineLimit(1).truncationMode(.middle)
                        Text(a.detail).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if a.state == "NeedsLogin" { Button("Log In…") { client.login(a.id) } }
                    if a.login.isEmpty { Button("Cancel") { client.send("account-delete", name: a.id) } }
                }
                .font(.callout).controlSize(.small)
            }
            switch s.tailscaleState {
            case "Running":
                Fact(label: "This Mac", value: s.selfIP)
                if !s.exitNode.isEmpty || s.devices.contains(where: \.exit) {
                    HStack {
                        Text("Exit node").foregroundStyle(.secondary)
                        Spacer()
                        Menu(s.exitNode.isEmpty ? "None" : s.exitName.shortened) {
                            Button("None") { client.send("exit") }
                            Section("Carries public traffic instead of \(s.warpActive ? "WARP" : "WireGuard")") {
                                ForEach(s.devices.filter(\.exit), id: \.self) { d in
                                    Button(d.online ? d.name : "\(d.name) (offline)") { client.send("exit", name: d.id) }.disabled(!d.online)
                                }
                            }
                        }
                        .fixedSize()
                    }
                    .font(.callout)
                }
                if s.exitUp { Fact(label: "Public IP", value: client.publicIP ?? "Checking…") }
                if !s.devices.isEmpty {
                    Button { showDevices.toggle() } label: {
                        HStack(spacing: 6) {
                            Text("Devices").foregroundStyle(.secondary)
                            Spacer()
                            Text("\(s.devices.count(where: \.online)) online")
                            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                                .rotationEffect(.degrees(showDevices ? 90 : 0))
                        }
                        .font(.callout).contentShape(.rect)
                    }
                    .buttonStyle(.plain).accessibilityValue(showDevices ? "Expanded" : "Collapsed")
                }
                if !showDevices {
                    EmptyView()
                } else if s.devices.count + s.extras.count > 12 {
                    // Runs into the popover's 14 pt padding so the scroll bar misses the copy buttons
                    ScrollView { DeviceList(client: client).padding(.trailing, 14) }.frame(height: 300).padding(.trailing, -14)
                } else {
                    DeviceList(client: client)
                }
            case "NeedsLogin":
                HStack {
                    Button("Log In…") { client.login() }
                    if s.accounts.isEmpty { Button("Custom Server…") { client.addCustomServer() } }
                }
            case "NeedsMachineAuth":
                Text("An admin needs to approve this Mac.").font(.callout).foregroundStyle(.secondary)
            case "": EmptyView()
            default: Text("Starting…").font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

struct CiscoSection: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Special")
                Text("(Cisco, Fortinet, etc.)").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Toggle("Special (Cisco, Fortinet, etc.)", isOn: Binding(get: { s.cisco || client.signingIn }, set: { client.setCisco($0) }))
                    .toggleStyle(.switch).labelsHidden().controlSize(.small)
                    .disabled(client.server == nil)
            }
            .font(.headline)
            HStack {
                Text("Server").foregroundStyle(.secondary)
                Spacer()
                Menu(client.server?.host ?? "Choose…") {
                    ForEach(client.presets.indices, id: \.self) { i in
                        let preset = client.presets[i]
                        Button(preset.name) { client.useServer(CiscoServer(host: preset.host, group: preset.group, type: preset.type)) }
                    }
                    if !client.presets.isEmpty { Divider() }
                    Menu("Other Server") {
                        ForEach(VPNKind.allCases, id: \.self) { kind in
                            Button("\(kind.title)\(kind.beta ? " (Beta)" : "")…") { client.typeServer(kind) }
                        }
                    }
                    Button("Manage Presets…") { client.openSettings(.cisco) }
                }
                .fixedSize().disabled(client.signingIn)
            }
            .font(.callout)
            if let kind = client.server?.kind {
                HStack(spacing: 6) {
                    Text("Type").foregroundStyle(.secondary)
                    Spacer()
                    if kind.beta { BetaPill() }
                    Text(kind.title)
                }
                .font(.callout)
            }
            if !client.presetsError.isEmpty {
                Text(client.presetsError).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let server = client.server, server.groups.count > 1 {
                HStack {
                    Text("Group").foregroundStyle(.secondary)
                    Spacer()
                    Menu(server.group ?? "Choose…") {
                        ForEach(server.groups, id: \.self) { name in Button(name) { client.useGroup(name) } }
                    }
                    .fixedSize().disabled(client.signingIn)
                }
                .font(.callout)
            }
            if client.signingIn {
                Text("Waiting for you to sign in…").font(.callout).foregroundStyle(.secondary)
            } else if s.ciscoUp {
                Fact(label: "VPN IP", value: s.ciscoIP)
            } else if s.cisco {
                Text("Connecting…").font(.callout).foregroundStyle(.secondary)
            } else if !s.ciscoError.isEmpty {
                Text(s.ciscoError.sentence).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else if s.ciscoKept {
                HStack {
                    Text("Still signed in").foregroundStyle(.secondary)
                    Spacer()
                    Button("Log Out") { client.logOutCisco() }.controlSize(.small)
                }
                .font(.callout)
            }
        }
        .disabled(client.helper != .ready)
    }
}

struct DeviceList: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(s.devices.enumerated()), id: \.element) { i, d in
                if !s.extras.isEmpty, i == 0 || s.devices[i - 1].tailnet != d.tailnet {
                    Text(s.accounts.first { $0.id == d.tailnet }?.name ?? "").font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1).padding(.top, i == 0 ? 0 : 6).accessibilityAddTraits(.isHeader)
                }
                HStack(spacing: 8) {
                    Image(systemName: d.online ? "circle.fill" : "circle").font(.system(size: 7))
                        .foregroundStyle(d.online ? .green : .secondary).accessibilityLabel(d.online ? "Online" : "Offline")
                    Text(d.name).lineLimit(1).foregroundStyle(d.online ? .primary : .secondary)
                    if d.clash {
                        Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                            .help("Unreachable: a device in another tailnet has the same address.")
                            .accessibilityLabel("Unreachable: a device in another tailnet has the same address")
                    }
                    Spacer()
                    Menu {
                        Button("Copy \(d.ip)") { client.copy(d.ip) }
                        Button("Copy \(d.host)") { client.copy(d.host) }
                    } label: { Image(systemName: "doc.on.doc") }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                        .accessibilityLabel("Copy address of \(d.name)")
                }
                .font(.callout)
            }
        }
    }
}

struct Footer: View {
    @ObservedObject var client: Client
    var body: some View {
        HStack {
            // Equally wide, so the credit is centered
            Button { client.openSettings(client.pane) } label: { Text("Settings").frame(width: 46) }
            Spacer()
            Credit()
            Spacer()
            Button { client.quit() } label: { Text("Quit").frame(width: 46) }.keyboardShortcut("q")
        }
        .controlSize(.small)
    }
}

struct Credit: View {
    static let site = URL(string: "https://barnav.pizza")!

    var body: some View {
        Link(destination: Self.site) {
            HStack(spacing: 4) {
                PizzaSlice().fill(style: FillStyle(eoFill: true)).frame(width: 11, height: 12).rotationEffect(.degrees(12)).accessibilityHidden(true)
                Text("Made by barnav.pizza")
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
    }
}

/// SF Symbols has no pizza. Fill all of it with the even-odd rule, which cuts out the pepperoni.
struct PizzaSlice: Shape {
    enum Part { case crust, cheese, pepperoni }
    var parts: [Part] = [.crust, .cheese, .pepperoni]

    func path(in r: CGRect) -> Path {
        func at(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: r.minX + x * r.width, y: r.minY + y * r.height) }
        var p = Path()
        if parts.contains(.crust) {
            var arc = Path()
            arc.move(to: at(0.11, 0.2))
            arc.addQuadCurve(to: at(0.89, 0.2), control: at(0.5, 0.02))
            p.addPath(arc.strokedPath(StrokeStyle(lineWidth: r.width * 0.21, lineCap: .round)))
        }
        if parts.contains(.cheese) {
            p.move(to: at(0.1, 0.38))
            p.addQuadCurve(to: at(0.9, 0.38), control: at(0.5, 0.2))
            p.addLine(to: at(0.57, 0.95))
            p.addQuadCurve(to: at(0.43, 0.95), control: at(0.5, 1.05))
            p.closeSubpath()
        }
        if parts.contains(.pepperoni) {
            for (x, y, d) in [(0.37, 0.46, 0.2), (0.62, 0.55, 0.2), (0.48, 0.75, 0.14)] {
                let c = at(x, y), d = d * r.width
                p.addEllipse(in: CGRect(x: c.x - d / 2, y: c.y - d / 2, width: d, height: d))
            }
        }
        return p
    }
}

extension String {
    /// A menu's title does not truncate itself, and a long email address would not fit the panel.
    var shortened: String { count > 28 ? "\(prefix(14))…\(suffix(13))" : self }
    var sentence: String { prefix(1).uppercased() + dropFirst() + (hasSuffix(".") ? "" : ".") }
}
