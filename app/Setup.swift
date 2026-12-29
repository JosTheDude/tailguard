// The setup window: install the helper, quit other VPN apps, pick a VPN. Opens by itself for a new user, and from Settings.
import SwiftUI

extension Client {
    /// True until something is set up. A helper of another version may not have said what is, so it doesn't count.
    var isNew: Bool {
        helper == .ready && !helperOutdated && server == nil && !status.tailscale && status.profiles.isEmpty
            && status.accounts.allSatisfy { $0.login.isEmpty }
    }
}

/// VPN apps that would fight over the network, found by bundle ID because names can change.
enum OtherVPNApps {
    static func matches(_ bundleID: String) -> Bool {
        let id = bundleID.lowercased()
        return ["vpn", "tailscale", "wireguard", "windscribe", "1dot1dot1dot1", "cisco.anyconnect", "cisco.secureclient", "globalprotect", "forticlient"]
            .contains(where: id.contains)
    }
    static func among(_ apps: [NSRunningApplication]) -> [NSRunningApplication] {
        apps.filter { $0.activationPolicy != .prohibited && matches($0.bundleIdentifier ?? "") }
    }
}

struct Setup: View {
    enum Page { case welcome, helper, others, pick, login, done }
    /// Also the lanes of the picture at the top, from top to bottom.
    enum Kind: CaseIterable { case wireguard, tailscale, work }

    @ObservedObject var client: Client
    let finish: () -> Void // closes the window and opens the panel
    let raise: () -> Void // brings the window back after a password prompt or the browser
    @State var page = Page.welcome
    @State var picked: Kind?
    @State private var hovered: Kind?
    @State private var others = OtherVPNApps.among(NSWorkspace.shared.runningApplications)
    @Environment(\.accessibilityReduceMotion) private var still

    private var needsHelper: Bool { client.helper != .ready || client.helperOutdated }
    private var lit: Set<Kind> {
        switch page {
        case .welcome: Set(Kind.allCases)
        case .pick: hovered.map { [$0] } ?? []
        case .login, .done: picked.map { [$0] } ?? []
        default: []
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Lanes(lit: lit).frame(height: page == .pick ? 208 : 280) // the choices need the room
            Group {
                switch page {
                case .welcome: welcome
                case .helper: helper
                case .others: otherApps
                case .pick: pick
                case .login: login
                case .done: done
                }
            }
            .padding(.horizontal, 40)
            .frame(maxHeight: .infinity, alignment: .top)
            .transition(still ? .opacity : .asymmetric(insertion: .offset(x: 32).combined(with: .opacity), removal: .offset(x: -32).combined(with: .opacity)))
            if let error = client.error {
                Label(error, systemImage: "exclamationmark.triangle").font(.callout).lineLimit(3).help(error)
                    .padding(.horizontal, 40).padding(.bottom, 20)
            }
        }
        .controlSize(.large)
        .frame(width: 480, height: 560)
        .background(Color(nsColor: .windowBackgroundColor))
        // Not the launch and quit notifications, which leave out menu bar apps
        .onReceive(NSWorkspace.shared.publisher(for: \.runningApplications).receive(on: DispatchQueue.main)) { apps in
            withAnimation(.smooth) { others = OtherVPNApps.among(apps) }
            if page == .others, others.isEmpty { go(.pick) }
        }
        .onChange(of: needsHelper) { _, needed in
            guard page == .helper, !needed else { return }
            raise()
            Task {
                try? await Task.sleep(for: .seconds(0.9)) // long enough to see that it worked
                if page == .helper { next() }
            }
        }
        .onChange(of: client.status.profiles) { old, new in if new.count > old.count { complete(.wireguard) } }
        .onChange(of: client.server?.host) { _, host in if host != nil { complete(.work) } }
        .onChange(of: client.status.tailscaleState) { _, state in
            if page == .login, state == "Running" { complete(.tailscale); raise() }
        }
    }

    private func go(_ to: Page) {
        client.error = nil
        withAnimation(still ? .easeOut(duration: 0.15) : .smooth(duration: 0.4)) { page = to; hovered = nil }
    }

    private func next() { go(needsHelper ? .helper : page != .others && !others.isEmpty ? .others : .pick) }

    private func complete(_ kind: Kind) {
        guard page == .pick || page == .login else { return }
        picked = kind
        go(.done)
    }

    private func words(_ title: String, _ detail: String) -> some View {
        VStack(spacing: 8) {
            Text(title).font(.title.weight(.semibold)).accessibilityAddTraits(.isHeader)
            Text(detail).font(.body).foregroundStyle(.secondary)
        }
        .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
    }

    private var welcome: some View {
        VStack(spacing: 32) {
            words("All your VPNs, side by side", "Use WireGuard, Tailscale and your work or school VPN at the same time. Setup takes about a minute.")
            Button("Get Started") { next() }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
        }
    }

    private var helper: some View {
        VStack(spacing: 32) {
            words("Install the helper", "A small background helper runs your connections. macOS will ask for an administrator password.")
            if !needsHelper {
                Label("Installed", systemImage: "checkmark.circle.fill").foregroundStyle(.green).font(.headline).transition(.scale(scale: 0.8).combined(with: .opacity))
            } else if client.busy {
                ProgressView().controlSize(.small)
            } else {
                Button("Install Helper…") { client.helperCommand("install") }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
        .animation(.smooth, value: needsHelper)
    }

    private var otherApps: some View {
        let names = Set(others.compactMap(\.localizedName)).sorted(), one = names.count == 1
        return VStack(spacing: 24) {
            words("Quit your other VPN apps", "\(names.formatted(.list(type: .and))) can stop Tailguard from working. Also turn off opening at login in \(one ? "its" : "their") settings.")
            HStack(spacing: 16) {
                ForEach(others, id: \.processIdentifier) { app in
                    Image(nsImage: app.icon ?? NSImage()).resizable().frame(width: 48, height: 48).transition(.scale.combined(with: .opacity))
                }
            }
            .accessibilityHidden(true)
            HStack(spacing: 12) {
                Button("Not Now") { go(.pick) }
                Button(one ? "Quit \(names[0])" : "Quit All") { others.forEach { $0.terminate() } }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
    }

    private var pick: some View {
        VStack(spacing: 20) {
            words("What do you want to use first?", "You can add the others at any time.")
            VStack(spacing: 8) {
                Button { client.importProfiles() } label: {
                    Choice(icon: "lock.shield.fill", title: "WireGuard", detail: "Import a config from your VPN", active: hovered == .wireguard)
                }
                .onHover { hover(.wireguard, $0) }
                Button {
                    if client.status.tailscaleState == "Running" { return complete(.tailscale) }
                    client.startTailscale()
                    picked = .tailscale
                    go(.login)
                } label: {
                    Choice(icon: "laptopcomputer.and.iphone", title: "Tailscale", detail: "Log in to reach your own devices", active: hovered == .tailscale)
                }
                .onHover { hover(.tailscale, $0) }
                Menu {
                    ForEach(VPNKind.allCases, id: \.self) { kind in
                        Button("\(kind.title)\(kind.beta ? " (Beta)" : "")…") { client.typeServer(kind) }
                    }
                } label: {
                    Choice(icon: "building.2.fill", title: "Work or school VPN", detail: "Cisco, GlobalProtect or Fortinet", active: hovered == .work)
                }
                .menuStyle(.button).onHover { hover(.work, $0) }
            }
            .buttonStyle(.plain).disabled(client.busy)
            Button("Set up later") { finish() }.buttonStyle(.plain).foregroundStyle(.secondary)
        }
    }

    private func hover(_ kind: Kind, _ inside: Bool) {
        if inside { hovered = kind } else if hovered == kind { hovered = nil }
    }

    private var login: some View {
        VStack(spacing: 32) {
            words("Log in to Tailscale", client.status.tailscaleState == "NeedsMachineAuth"
                ? "You're logged in. An admin of this tailnet needs to approve this Mac." : "Finish logging in on the page that opens in your browser.")
            ProgressView().controlSize(.small)
            HStack(spacing: 12) {
                Button("Back") { go(.pick) }
                if client.status.tailscaleState == "NeedsLogin" { Button("Open Page Again") { client.login() } }
            }
        }
    }

    private var done: some View {
        VStack(spacing: 32) {
            switch picked {
            case .tailscale: words("Tailscale is connected", "Your devices are reachable now. Tailguard lives in the menu bar, behind the shield.")
            case .work: words("Your server is saved", "To sign in, click the shield in the menu bar and turn on Special.")
            default: words("Your config is ready", "To connect, click the shield in the menu bar and turn on WireGuard.")
            }
            HStack(spacing: 12) {
                Button("Add Another") { go(.pick) }
                Button("Open Tailguard") { finish() }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
    }
}

/// The app icon with one lane per kind of VPN running through it. They draw in once, and nothing keeps moving after that.
private struct Lanes: View {
    let lit: Set<Setup.Kind>
    @State private var drawn = false
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        ZStack {
            VStack(spacing: 20) {
                ForEach(Array(Setup.Kind.allCases.enumerated()), id: \.element) { i, kind in
                    Capsule().fill(.quaternary).overlay {
                        Capsule().fill(Color(red: 0.13, green: 0.68, blue: 0.42)).opacity(lit.contains(kind) ? 1 : 0)
                            .animation(.smooth(duration: 0.3), value: lit)
                    }
                    .frame(height: 4)
                    .scaleEffect(x: drawn ? 1 : 0, anchor: .leading)
                    .animation(still ? nil : .smooth(duration: 0.8).delay(0.15 + Double(i) * 0.12), value: drawn)
                }
            }
            .mask { LinearGradient(stops: [.init(color: .clear, location: 0), .init(color: .black, location: 0.25), .init(color: .black, location: 0.75), .init(color: .clear, location: 1)], startPoint: .leading, endPoint: .trailing) }
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 128, height: 128)
                .scaleEffect(drawn ? 1 : 0.8).opacity(drawn ? 1 : 0)
                .animation(still ? nil : .spring(duration: 0.6, bounce: 0.3), value: drawn)
        }
        .padding(.top, 16)
        .onAppear { drawn = true }
        .accessibilityHidden(true)
    }
}

private struct Choice: View {
    let icon: String, title: String, detail: String, active: Bool
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon).font(.title3).foregroundStyle(.tint).frame(width: 32).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body.weight(.medium))
                Text(detail).font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary).offset(x: active ? 2 : 0).accessibilityHidden(true)
        }
        .padding(12).background(.quaternary.opacity(active ? 1 : 0.5), in: .rect(cornerRadius: 12)).contentShape(.rect)
        .animation(.smooth(duration: 0.2), value: active)
    }
}
