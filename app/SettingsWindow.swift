import ServiceManagement
import SwiftUI

enum Pane: String, CaseIterable, Identifiable {
    case general = "General", tools = "Tools", wireguard = "WireGuard", warp = "Cloudflare WARP", tailscale = "Tailscale", openvpn = "OpenVPN", cisco = "Special", helper = "Helper", credits = "Credits"
    var id: Self { self }
    var color: Color {
        switch self {
        case .general: .gray
        case .tools: .purple
        case .wireguard: .red
        case .warp: .orange
        case .openvpn: .green
        case .tailscale: .indigo
        case .cisco: .blue
        case .helper: .brown
        case .credits: .pink
        }
    }
    var symbol: String {
        switch self {
        case .general: "gearshape"
        case .tools: "square.grid.2x2"
        case .wireguard: "globe"
        case .warp: "cloud"
        case .openvpn: "key.horizontal"
        case .tailscale: "point.3.connected.trianglepath.dotted"
        case .cisco: "building.2"
        case .helper: "wrench.and.screwdriver"
        case .credits: "heart"
        }
    }
}

struct SettingsView: View {
    @ObservedObject var client: Client

    var body: some View {
        NavigationSplitView {
            List(Pane.allCases.filter { pane in Tool.allCases.allSatisfy { $0.pane != pane || client.tools.contains($0) } }, selection: Binding(get: { client.pane }, set: { client.pane = $0 ?? client.pane })) {
                PaneLabel(pane: $0)
            }
            .navigationSplitViewColumnWidth(180)
            .toolbar(removing: .sidebarToggle)
        } detail: {
            Group {
                switch client.pane {
                case .general: GeneralPane(client: client)
                case .tools: ToolsPane(client: client)
                case .wireguard: WireGuardPane(client: client)
                case .warp: WARPPane(client: client)
                case .openvpn: OpenVPNPane(client: client)
                case .tailscale: TailscalePane(client: client)
                case .cisco: CiscoPane(client: client)
                case .helper: HelperPane(client: client)
                case .credits: CreditsPane()
                }
            }
            .formStyle(.grouped)
            .transition(.opacity)
            .animation(.easeOut(duration: 0.15), value: client.pane)
            .navigationTitle(client.pane.rawValue)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if let error = client.error {
                    HStack {
                        // Not fixedSize: that makes the window's minimum height that of a one-word-wide column
                        Label(error, systemImage: "exclamationmark.triangle")
                        Spacer()
                        Button("Dismiss") { client.error = nil }
                    }
                    .font(.callout).padding(12).background(.bar)
                }
            }
        }
        .frame(minWidth: 640, minHeight: 420)
    }
}

private struct PaneLabel: View {
    let pane: Pane
    var body: some View {
        Label {
            Text(pane.rawValue)
        } icon: {
            Tile(pane: pane)
        }
    }
}

struct GeneralPane: View {
    @ObservedObject var client: Client
    @State private var atLogin = SMAppService.mainApp.status == .enabled
    @AppStorage("checkUpdates") private var checkUpdates = true
    @AppStorage("betaUpdates") private var betaUpdates = Client.betaByDefault
    @AppStorage(Telemetry.key) private var shareStats = true

    private var updateDetail: String {
        if let update = client.update { return "Version \(update) is available." }
        guard let checked = client.updateChecked else { return "Not checked for updates yet." }
        return "Up to date, checked \(checked.formatted(date: .abbreviated, time: .shortened))."
    }

    private func setting(_ key: String, _ value: Bool) -> Binding<Bool> {
        Binding(get: { value }, set: { client.set(key, $0) })
    }

    var body: some View {
        let s = client.status
        Form {
            Section {
                HStack(spacing: 12) {
                    Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 48, height: 48).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Tailguard").font(.title3.weight(.semibold))
                        Text(client.helper == .ready ? s.title : "The helper is not running").foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Open Setup…") { client.openSetup() }
                }
            }
            Section("Privacy") {
                Toggle(isOn: setting("privacy", s.privacy)) {
                    Text("Privacy mode")
                    Text("Blocks public traffic whenever neither WireGuard, WARP nor an exit node is carrying it, even if you turned them off.")
                }
                .accessibilityLabel("Privacy mode")
                Toggle(isOn: setting("lan", s.lan)) {
                    Text("Allow local network in privacy mode")
                    Text("Keeps printers, AirDrop and your router reachable.")
                }
                .accessibilityLabel("Allow local network in privacy mode")
            }
            .disabled(client.helper != .ready)
            Section("Connection") {
                Toggle(isOn: setting("reconnect", s.reconnect)) {
                    Text("Reconnect automatically")
                    Text("Retries WireGuard and WARP after failures, sleep and network changes.")
                }
                .accessibilityLabel("Reconnect automatically")
                .disabled(client.helper != .ready)
                Toggle("Open at login", isOn: $atLogin)
                    .onChange(of: atLogin) { _, on in
                        do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } }
                        catch { client.error = error.localizedDescription }
                    }
            }
            Section("Updates") {
                LabeledContent {
                    if client.update != nil {
                        Button("How to Update…") { client.showUpdate() }
                    } else {
                        Button("Check Now") { client.checkUpdate(asked: true) }.disabled(client.checkingUpdate)
                    }
                } label: {
                    Text("Version \(Client.bundledVersion)")
                    Text(updateDetail)
                }
                Toggle(isOn: $checkUpdates) {
                    Text("Check for updates automatically")
                    Text("Get notified for updates on the latest features and changes for Tailguard. Nothing is downloaded or installed.")
                }
                .accessibilityLabel("Check for updates automatically")
                Toggle(isOn: $betaUpdates) {
                    Text("Get beta updates")
                    Text("Get beta channel updates. These are experimental with more features but potential bugs.")
                }
                .accessibilityLabel("Get beta updates")
                .disabled(client.checkingUpdate)
                .onChange(of: betaUpdates) { client.betaUpdatesChanged() }
            }
            Section("Usage statistics") {
                Toggle(isOn: $shareStats) {
                    Text("Share usage statistics")
                    Text("Once a day: the version, your macOS version and the tools you chose. No addresses, names or IDs.")
                }
                .accessibilityLabel("Share usage statistics")
                WhatIsSent(tools: client.tools)
            }
        }
    }
}

struct ToolsPane: View {
    @ObservedObject var client: Client
    @Environment(\.accessibilityReduceMotion) private var still
    var body: some View {
        Form {
            Section {
                ForEach(Tool.allCases) { tool in
                    let shown = client.tools.contains(tool)
                    Toggle(isOn: Binding(get: { shown }, set: { on in
                        let now = Set(client.tools)
                        withAnimation(still ? nil : .spring(duration: 0.35, bounce: 0.3)) { _ = client.choose(on ? now.union([tool]) : now.subtracting([tool])) }
                    })) {
                        HStack(spacing: 12) {
                            Tile(pane: tool.pane, size: 30).opacity(shown ? 1 : 0.5)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(tool.title)
                                    if tool.beta { BetaPill() }
                                }
                                Text(tool.detail).font(.callout).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .accessibilityLabel("\(tool.title). \(tool.detail)")
                }
            } header: {
                Text("Your tools")
            } footer: {
                Text("Only these are in the menu bar panel and in Settings. Removing one keeps its profiles and logins.").foregroundStyle(.secondary)
            }
        }
    }
}

struct WARPPane: View {
    @ObservedObject var client: Client
    @State private var deleting = false
    var body: some View {
        let s = client.status
        Form {
            Section {
                LabeledContent {
                    if s.warp {
                        Button("Delete…", role: .destructive) { deleting = true }
                    } else {
                        HStack {
                            Button("Set Up…") { client.setWARP(true) }
                            ConfirmButton("Import…", client, op: "import") { client.importProfiles(.warp) }
                        }
                    }
                } label: {
                    Text(s.warp ? "This Mac is set up" : "Not set up yet")
                    Text(s.warp ? "Turn WARP on in the menu bar panel." : "Setting it up registers this Mac with Cloudflare. If Cloudflare refuses, import a WARP profile.")
                }
            } footer: {
                Text("WARP takes WireGuard’s place while it is on, because only one of them can carry your internet traffic. It hides that traffic from your network, but websites may still see roughly where you are.")
                    .foregroundStyle(.secondary)
            }
            .disabled(client.helper != .ready)
        }
        .confirmationDialog("Delete WARP from this Mac?", isPresented: $deleting) {
            Button("Delete", role: .destructive) { client.send("warp-delete") }
        } message: { Text("This deletes its keys, and this Mac’s registration with Cloudflare if Tailguard made it. You can set it up again at any time.") }
    }
}

struct OpenVPNPane: View {
    @ObservedObject var client: Client
    @State private var deleting: String?
    var body: some View {
        let s = client.status
        Form {
            Section {
                if s.openvpnProfiles.isEmpty {
                    Text("No profiles yet. Import the .ovpn file from your work, school or own server.").foregroundStyle(.secondary)
                }
                ForEach(s.openvpnProfiles, id: \.name) { p in
                    ChoiceRow(name: p.name, active: p.name == s.openvpnActive, verb: "Delete") { client.send("openvpn-profile", name: p.name) } delete: { deleting = p.name }
                        .help(p.host)
                }
            } header: {
                HStack {
                    Text("Profiles")
                    Spacer()
                    ConfirmButton("Import…", client, op: "openvpn-import") { client.importProfiles(.openvpn) }.controlSize(.small)
                }
            } footer: {
                Text("Only traffic for the server’s own network goes through it. Servers that want all of your traffic are refused, and scripts in a profile never run.").foregroundStyle(.secondary)
            }
            .disabled(client.helper != .ready)
        }
        .confirmationDialog("Delete \(deleting ?? "")?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            presenting: deleting) { name in
            Button("Delete", role: .destructive) { client.send("openvpn-delete", name: name) }
        } message: { _ in Text("Its keys are deleted too. To use it again, you need the original .ovpn file.") }
    }
}

/// One of several saved things: click it to use it, or the trash to delete it.
private struct ChoiceRow: View {
    let name: String, active: Bool, verb: String
    let use: () -> Void, delete: () -> Void

    var body: some View {
        HStack {
            Button { if !active { use() } } label: {
                HStack {
                    Image(systemName: active ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(active ? AnyShapeStyle(.tint) : AnyShapeStyle(.tertiary))
                    Text(name).lineLimit(1)
                    Spacer()
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(name).accessibilityAddTraits(active ? .isSelected : [])
            Button(action: delete) { Image(systemName: "trash") }
                .buttonStyle(.borderless).help(verb).accessibilityLabel("\(verb) \(name)")
        }
    }
}

private struct WireGuardPane: View {
    @ObservedObject var client: Client
    @State private var deleting: String?

    var body: some View {
        let s = client.status
        Form {
            Section {
                if s.profiles.isEmpty {
                    Text("No profiles yet. Import a WireGuard config from your VPN provider or your own server.").foregroundStyle(.secondary)
                }
                ForEach(s.profiles, id: \.self) { name in
                    ChoiceRow(name: name, active: name == s.active, verb: "Delete") { client.send("profile", name: name) } delete: { deleting = name }
                }
            } header: {
                HStack {
                    Text("Profiles")
                    Spacer()
                    ConfirmButton("Import…", client, op: "import") { client.importProfiles() }.controlSize(.small)
                }
            } footer: {
                if !s.profiles.isEmpty { Text(s.warpActive ? "WARP is on. The profile you click is used once you turn on WireGuard." : "Click a profile to use it.").foregroundStyle(.secondary) }
            }
            .disabled(client.helper != .ready)
        }
        .confirmationDialog("Delete \(deleting ?? "")?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            presenting: deleting) { name in
            Button("Delete", role: .destructive) { client.send("delete", name: name) }
        } message: { _ in Text("Its keys are deleted too. To use it again, you need the original config file.") }
    }
}

private struct TailscalePane: View {
    @ObservedObject var client: Client
    @State private var removing: Account?

    var body: some View {
        let s = client.status
        Form {
            Section {
                if s.accounts.isEmpty {
                    Text(s.tailscaleState.isEmpty ? "No tailnets yet. Turn Tailscale on in the menu bar panel to add one."
                        : "No tailnets yet. Add one to log in with your browser.").foregroundStyle(.secondary)
                }
                ForEach(s.accounts, id: \.id) { a in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(a.title).lineLimit(1).truncationMode(.middle)
                            Text(s.severalTailnets && a.id == s.account ? "Main tailnet · \(a.detail)" : a.detail).font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if s.severalTailnets && a.id != s.account && !a.login.isEmpty {
                            Button("Make Main") { client.send("account-main", name: a.id) }.controlSize(.small)
                        }
                        Toggle(a.title, isOn: Binding(get: { a.on }, set: { client.turnAccount(a.id, on: $0) }))
                            .toggleStyle(.switch).labelsHidden().controlSize(.small)
                            .disabled(a.on && s.extras.isEmpty || a.login.isEmpty)
                        Button { removing = a } label: { Image(systemName: "trash") }
                            .buttonStyle(.borderless).help("Remove").accessibilityLabel("Remove \(a.title)")
                    }
                }
                Toggle(isOn: Binding(get: { s.severalTailnets }, set: { client.set("severalTailnets", $0) })) {
                    HStack(spacing: 6) {
                        Text("Use several tailnets at once")
                        BetaPill()
                    }
                    Text("Allows you to connect to multiple tailnets at once by giving each device its own route. This feature is experimental.")
                }
                .accessibilityLabel("Use several tailnets at once, beta")
            } header: {
                HStack {
                    Text("Tailnets")
                    Spacer()
                    Menu("Add", systemImage: "plus") {
                        Button("Tailscale…") { client.addAccount() }
                        Button("Custom Server…") { client.addCustomServer() }
                    }
                    .fixedSize().controlSize(.small).disabled(s.tailscaleState.isEmpty)
                }
            } footer: {
                if !s.accounts.isEmpty {
                    Text(s.severalTailnets ? "Every tailnet that is on works at the same time. Only the main one can use exit nodes, and it wins if two devices have the same address."
                        : "One tailnet is on at a time. Turning on another switches to it.").foregroundStyle(.secondary)
                }
            }
            .disabled(client.helper != .ready)
        }
        .confirmationDialog("Remove \(removing?.title ?? "")?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            presenting: removing) { a in
            Button("Remove", role: .destructive) { client.send("account-delete", name: a.id) }
        } message: { a in
            Text((a.on ? "This disconnects you from it. " : "")
                + "To use it again, you need to log in. This Mac stays in the tailnet's device list until you delete it in the Tailscale admin console.")
        }
    }
}

private struct CiscoPane: View {
    @ObservedObject var client: Client
    @State private var editing: Edit?
    @State private var deleting: Int?

    private struct Edit: Identifiable {
        let index: Int? // nil for a new one
        var id: Int { index ?? -1 }
    }

    var body: some View {
        Form {
            Section {
                if !client.presetsError.isEmpty {
                    Label(client.presetsError, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                } else if client.presets.isEmpty {
                    Text("No presets yet. Add the servers you use to pick them by name.").foregroundStyle(.secondary)
                }
                ForEach(client.presets.indices, id: \.self) { i in
                    let preset = client.presets[i]
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(preset.name).lineLimit(1)
                            Text([(preset.type ?? .cisco).title, preset.host, preset.group].compactMap { $0 }.joined(separator: " · "))
                                .font(.callout).foregroundStyle(.secondary).lineLimit(1)
                        }
                        Spacer()
                        if let site = preset.login, SavedLogin.exists(site) {
                            Button { client.forgetLogin(site) } label: { Image(systemName: "key") }
                                .help("Forget the saved login for \(site)").accessibilityLabel("Forget saved login for \(preset.name)")
                        }
                        Button { editing = Edit(index: i) } label: { Image(systemName: "pencil") }
                            .help("Edit").accessibilityLabel("Edit \(preset.name)")
                        Button { deleting = i } label: { Image(systemName: "trash") }
                            .help("Delete").accessibilityLabel("Delete \(preset.name)")
                    }
                    .buttonStyle(.borderless)
                }
            } header: {
                HStack {
                    Text("Presets")
                    Spacer()
                    // Saving over a file that could not be read would lose it
                    Button("Add…", systemImage: "plus") { editing = Edit(index: nil) }.controlSize(.small).disabled(!client.presetsError.isEmpty)
                }
            } footer: {
                HStack {
                    Text("Presets hold no passwords, so the file is safe to share.").foregroundStyle(.secondary)
                    Spacer()
                    if FileManager.default.fileExists(atPath: CiscoPreset.file.path) {
                        Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([CiscoPreset.file]) }.controlSize(.small)
                    }
                }
            }
            Section("Session") {
                Toggle(isOn: Binding(get: { client.status.keepCisco }, set: { client.set("keepCisco", $0) })) {
                    Text("Stay signed in when turned off")
                    Text("Turning it back on skips the sign-in while your server allows it. Quitting Tailguard logs you out.")
                }
                .accessibilityLabel("Stay signed in when turned off")
            }
            .disabled(client.helper != .ready)
        }
        .sheet(item: $editing) { edit in
            PresetEditor(preset: edit.index.map { client.presets[$0] } ?? CiscoPreset(name: "", host: ""), isNew: edit.index == nil) { preset in
                var all = client.presets
                if let i = edit.index { all[i] = preset } else { all.append(preset) }
                try client.savePresets(all)
            }
        }
        .confirmationDialog("Delete \(deleting.map { client.presets[$0].name } ?? "")?",
                            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting) { i in
            Button("Delete", role: .destructive) {
                var all = client.presets
                all.remove(at: i)
                do { try client.savePresets(all) } catch { client.error = error.localizedDescription }
            }
        } message: { _ in Text("A login saved for it is forgotten too.") }
    }
}

struct PresetEditor: View {
    @State var preset: CiscoPreset
    let isNew: Bool
    let save: (CiscoPreset) throws -> Void
    @State private var error = ""
    @Environment(\.dismiss) private var dismiss

    private func optional(_ path: WritableKeyPath<CiscoPreset, String?>) -> Binding<String> {
        Binding(get: { preset[keyPath: path] ?? "" }, set: { preset[keyPath: path] = $0.isEmpty ? nil : $0 })
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section(isNew ? "New Preset" : "Edit Preset") {
                    TextField("Name", text: $preset.name, prompt: Text("Example University"))
                    Picker("Type", selection: Binding(get: { preset.type ?? .cisco }, set: { preset.type = $0 == .cisco ? nil : $0 })) {
                        ForEach(VPNKind.allCases, id: \.self) { Text($0.title + ($0.beta ? " (Beta)" : "")) }
                    }
                    TextField("Server", text: $preset.host, prompt: Text("vpn.example.edu"))
                    TextField((preset.type ?? .cisco).groupTitle, text: optional(\.group), prompt: Text("Server's default"))
                }
                Section {
                    TextField("Login site", text: optional(\.login), prompt: Text("login.example.edu"))
                } footer: {
                    Text("Optional. The site your sign-in page is on. Tailguard can then keep your login in your Keychain and fill it in there.")
                        .foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            HStack {
                Text(error).foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    do {
                        try save(preset.checked())
                        dismiss()
                    } catch { self.error = error.localizedDescription }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(preset.name.isEmpty || preset.host.isEmpty)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 420, height: 370)
    }
}

private struct CreditsPane: View {
    private func row(_ name: String, _ detail: String, _ url: String) -> some View {
        LabeledContent {
            Link(destination: URL(string: url)!) { Image(systemName: "arrow.up.right") }
                .buttonStyle(.plain).foregroundStyle(.secondary).accessibilityLabel("Open the \(name) website")
        } label: {
            Text(name)
            Text(detail)
        }
    }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 14) {
                    ZStack {
                        PizzaSlice(parts: [.cheese]).fill(Color(red: 1, green: 0.8, blue: 0.36).gradient)
                        PizzaSlice(parts: [.crust]).fill(Color(red: 0.82, green: 0.52, blue: 0.24).gradient)
                        PizzaSlice(parts: [.pepperoni]).fill(Color(red: 0.84, green: 0.27, blue: 0.2).gradient)
                    }
                    .frame(width: 60, height: 66).rotationEffect(.degrees(12)).accessibilityHidden(true)
                    VStack(spacing: 2) {
                        Text("Made by").font(.callout).foregroundStyle(.secondary)
                        Text("barnav.pizza").font(.title.weight(.semibold))
                    }
                    HStack {
                        Link("Website", destination: Credit.site)
                        Link("GitHub", destination: URL(string: "https://github.com/JosTheDude")!)
                        Link("Twitter", destination: URL(string: "https://x.com/barnav")!)
                    }
                    .buttonStyle(.bordered)
                }
                .frame(maxWidth: .infinity).padding(.vertical, 20)
            }
            Section("Built with") {
                row("Tailscale", "Connects your tailnets.", "https://tailscale.com")
                row("WireGuard", "Carries your public traffic.", "https://www.wireguard.com")
                row("Cloudflare WARP", "Carries your public traffic, if you choose it.", "https://one.one.one.one")
                row("OpenVPN", "Connects to OpenVPN servers.", "https://openvpn.net/community/")
                row("OpenConnect", "Connects to Cisco, GlobalProtect and Fortinet.", "https://gitlab.com/openconnect/openconnect")
            }
            Section {
                row("Source code", "Tailguard is open source, under the MIT license.", "https://github.com/JosTheDude/tailguard")
            }
        }
    }
}

private struct HelperPane: View {
    @ObservedObject var client: Client

    private func row(_ title: String, _ detail: String, _ button: String, role: ButtonRole? = nil, op: String? = nil, action: @escaping () -> Void) -> some View {
        LabeledContent {
            if let op { ConfirmButton(button, client, op: op, action: action) } else { Button(button, role: role, action: action) }
        } label: {
            Text(title)
            Text(detail)
        }
    }

    var body: some View {
        let ready = client.helper == .ready
        Form {
            Section("Troubleshooting") {
                row("Reconnect", "Restarts the tunnels that are on.", "Reconnect", op: "reconnect") { client.send("reconnect") }
                row("Report", "Hides your addresses and tailnet names. Read it before you post it.", "Copy", op: "copy") { client.send("diagnostics") }
                row("Reset networking", "Turns off every tunnel and privacy mode.", "Reset", op: "reset") { client.send("reset") }
            }
            .disabled(!ready)
            Section("Background helper") {
                if client.helper == .missing {
                    row("Not installed", "It manages routes, DNS and the firewall.", "Install…") { client.helperCommand("install") }
                } else {
                    row(ready ? "Version \(client.status.version)" : "Not responding", "It manages routes, DNS and the firewall.",
                        ready ? "Update…" : "Reinstall…") { client.updateHelper() }
                    row("Uninstall", "Deletes your VPN profiles and logs this Mac out of every tailnet.", "Uninstall…", role: .destructive) { client.uninstallHelper() }
                }
            }
            .disabled(client.busy)
        }
    }
}
