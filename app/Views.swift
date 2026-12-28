import ServiceManagement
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
        switch state {
        case "connected" where !fullTunnel: return "Both tunnels are up. This profile only carries its own networks, so public traffic uses your normal connection."
        case "connected": return privacyActive ? "Public traffic can only leave through WireGuard." : "Both tunnels are up. Privacy mode is off."
        case "blocked" where wireguardUp && !fullTunnel: return "Privacy mode is blocking public traffic because this profile does not carry it."
        case "reconnecting": return privacyActive ? "Public traffic is blocked until WireGuard is up." : "Public traffic may use your normal connection."
        case "blocked": return "Privacy mode is blocking public traffic because WireGuard is not up."
        case "partial" where cisco && !wireguard && !tailscale: return "Only the Cisco VPN is on. Public traffic uses your normal connection."
        case "partial": return wireguardUp ? "WireGuard is up. The tailnet is not." : tailscaleState == "Running"
            ? "The tailnet is up. Public traffic uses your normal connection." : "Something needs your attention below."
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
    @State var settings = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if client.helper == .missing {
                Setup(client: client)
            } else {
                Header(client: client)
                if client.helperOutdated {
                    Button("Update Helper…") { client.helperCommand("install") }
                }
                if client.helper == .connecting {
                    Button("Reinstall Helper…") { client.helperCommand("install") }.disabled(client.busy)
                }
                Divider()
                if settings {
                    SettingsPane(client: client)
                } else {
                    WireGuardSection(client: client)
                    Divider()
                    TailscaleSection(client: client)
                    Divider()
                    CiscoSection(client: client)
                }
            }
            if let error = client.error {
                Label(error, systemImage: "exclamationmark.triangle").font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            Footer(client: client, settings: $settings)
        }
        .padding(14)
        .frame(width: 320)
    }
}

struct Setup: View {
    @ObservedObject var client: Client
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Set up Tailguard").font(.headline)
            Text("Tailguard needs a small background helper to manage routes, DNS and the firewall. macOS will ask for an administrator password.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Button("Install Helper…") { client.helperCommand("install") }
                .buttonStyle(.borderedProminent).disabled(client.busy)
        }
    }
}

struct Header: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status, ready = client.helper == .ready
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: ready ? s.symbol : "shield.slash").font(.title2).foregroundStyle(ready ? s.tint : .secondary)
                .frame(width: 26).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(ready ? s.title : "Waiting for the helper…").font(.headline)
                if ready {
                    Text(s.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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

struct Row: View {
    let title: String
    let key: String
    let value: Bool
    @ObservedObject var client: Client
    var body: some View {
        HStack {
            Text(title)
            Spacer()
            Toggle(title, isOn: Binding(get: { value }, set: { client.set(key, $0) }))
                .toggleStyle(.switch).labelsHidden().controlSize(.small)
        }
        .disabled(client.helper != .ready)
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
        let s = client.status
        VStack(alignment: .leading, spacing: 8) {
            Row(title: "WireGuard", key: "wireguard", value: s.wireguard, client: client).font(.headline)
            if s.profiles.isEmpty {
                Button("Import Profile…") { client.importProfiles() }.disabled(client.helper != .ready)
            } else {
                HStack {
                    Text("Location").foregroundStyle(.secondary)
                    Spacer()
                    Menu(s.active.isEmpty ? "Choose…" : s.active) {
                        ForEach(s.profiles, id: \.self) { name in
                            Button(name) { client.send("profile", name: name) }
                        }
                        Divider()
                        Button("Import Profile…") { client.importProfiles() }
                    }
                    .fixedSize()
                }
                .font(.callout)
            }
            if s.wireguardUp && s.fullTunnel { Fact(label: "Public IP", value: client.publicIP ?? "Checking…") }
            if s.wireguard && !s.wireguardError.isEmpty {
                Text(s.wireguardError.sentence).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct TailscaleSection: View {
    @ObservedObject var client: Client
    var body: some View {
        let s = client.status
        VStack(alignment: .leading, spacing: 8) {
            Row(title: "Tailscale", key: "tailscale", value: s.tailscale, client: client).font(.headline)
            if !s.tailscaleError.isEmpty {
                Text(s.tailscaleError.sentence).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            switch s.tailscaleState {
            case "Running":
                Fact(label: "Tailnet", value: s.tailnet)
                Fact(label: "This Mac", value: s.selfIP)
                if s.devices.count > 12 {
                    // Runs into the popover's 14 pt padding so the scroll bar misses the copy buttons
                    ScrollView { DeviceList(client: client).padding(.trailing, 14) }.frame(height: 300).padding(.trailing, -14)
                } else {
                    DeviceList(client: client)
                }
            case "NeedsLogin": Button("Log In…") { client.login() }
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
                Text("Cisco")
                Spacer()
                Toggle("Cisco", isOn: Binding(get: { s.cisco || client.signingIn }, set: { client.setCisco($0) }))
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
                        Button(preset.name) { client.useServer(CiscoServer(host: preset.host, group: preset.group)) }
                    }
                    if !client.presets.isEmpty { Divider() }
                    Button("Other Server…") { client.typeServer() }
                    Button("Edit Presets…") { client.editPresets() }
                }
                .fixedSize()
            }
            .font(.callout)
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
                    .fixedSize()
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
            }
        }
        .disabled(client.helper != .ready || client.signingIn)
    }
}

struct DeviceList: View {
    @ObservedObject var client: Client
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(client.status.devices, id: \.self) { d in
                HStack(spacing: 8) {
                    Image(systemName: d.online ? "circle.fill" : "circle").font(.system(size: 7))
                        .foregroundStyle(d.online ? .green : .secondary).accessibilityLabel(d.online ? "Online" : "Offline")
                    Text(d.name).lineLimit(1).foregroundStyle(d.online ? .primary : .secondary)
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

struct SettingsPane: View {
    @ObservedObject var client: Client
    @State private var atLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        let s = client.status
        VStack(alignment: .leading, spacing: 10) {
            Row(title: "Privacy mode", key: "privacy", value: s.privacy, client: client)
            Text("Blocks public traffic whenever WireGuard is not carrying it, even if you turned WireGuard off.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Row(title: "Allow local network in privacy mode", key: "lan", value: s.lan, client: client)
            Row(title: "Reconnect automatically", key: "reconnect", value: s.reconnect, client: client)
            HStack {
                Text("Open at login")
                Spacer()
                Toggle("Open at login", isOn: $atLogin).toggleStyle(.switch).labelsHidden().controlSize(.small)
                    .onChange(of: atLogin) { _, on in
                        do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } }
                        catch { client.error = error.localizedDescription }
                    }
            }
            Divider()
            HStack {
                Text("Profiles").font(.headline)
                Spacer()
                Button("Import…") { client.importProfiles() }
            }
            ForEach(s.profiles, id: \.self) { name in
                HStack {
                    Text(name).lineLimit(1)
                    Spacer()
                    Button { client.send("delete", name: name) } label: { Image(systemName: "trash") }
                        .buttonStyle(.borderless).accessibilityLabel("Delete \(name)")
                }
                .font(.callout)
            }
        }
    }
}

struct Footer: View {
    @ObservedObject var client: Client
    @Binding var settings: Bool
    var body: some View {
        HStack {
            if client.helper != .missing {
                Button(settings ? "Done" : "Settings") { settings.toggle() }
                Menu("Diagnostics") {
                    Button("Copy Redacted Report") { client.send("diagnostics") }
                    Button("Reconnect") { client.send("reconnect") }
                    Divider()
                    if let site = client.loginSite { Button("Forget Saved Login") { SavedLogin.forget(site) } }
                    Button("Reset Networking") { client.send("reset") }
                    Button("Update Helper…") { client.updateHelper() }
                    Button("Uninstall Helper…") { client.uninstallHelper() }
                }
                .fixedSize()
            }
            Spacer()
            Button("Quit") { client.quit() }.keyboardShortcut("q")
        }
        .controlSize(.small)
    }
}

extension String {
    var sentence: String { prefix(1).uppercased() + dropFirst() + (hasSuffix(".") ? "" : ".") }
}
