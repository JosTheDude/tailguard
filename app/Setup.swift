// The setup window: pick your tools, install the helper, quit other VPN apps, set up each tool. Opens by itself for a new user, and from Settings.
import SwiftUI

extension Client {
    /// True until something is set up. A helper of another version may not have said what is, so it doesn't count.
    var isNew: Bool {
        helper == .ready && !helperOutdated && used.isEmpty
    }

    /// Whether there is nothing left to do in setup for this tool.
    func isSetUp(_ tool: Tool) -> Bool {
        switch tool { // turned on is not enough for these two
        case .tailscale: status.tailscaleState == "Running" || status.accounts.contains { !$0.login.isEmpty }
        case .wireguard: !status.profiles.isEmpty
        default: used.contains(tool)
        }
    }
}

/// VPN apps that would fight over the network, found by bundle ID because names can change.
enum OtherVPNApps {
    static func matches(_ bundleID: String) -> Bool {
        let id = bundleID.lowercased()
        return ["vpn", "tailscale", "wireguard", "windscribe", "1dot1dot1dot1", "cisco.anyconnect", "cisco.secureclient", "globalprotect", "forticlient", "tunnelblick"]
            .contains(where: id.contains)
    }
    static func among(_ apps: [NSRunningApplication]) -> [NSRunningApplication] {
        apps.filter { $0.activationPolicy != .prohibited && matches($0.bundleIdentifier ?? "") }
    }
}

struct Setup: View {
    enum Page: Hashable { case welcome, tools, helper, others, tool(Tool), done }

    @ObservedObject var client: Client
    let finish: () -> Void // closes the window and opens the panel
    let raise: () -> Void // brings the window back after a password prompt or the browser
    @State var page = Page.welcome
    @State var picked: Set<Tool>
    let sentOpen: Bool // for the snapshots
    @State var steps: [Tool] = [] // the picked tools that still needed something when their turn began
    @State private var worked: Tool? // shows its checkmark before moving on
    @State private var waiting = false // for a login in the browser
    @State private var others = OtherVPNApps.among(NSWorkspace.shared.runningApplications)
    @AppStorage(Telemetry.key) private var shareStats = true
    @Environment(\.accessibilityReduceMotion) private var still

    init(client: Client, finish: @escaping () -> Void, raise: @escaping () -> Void, page: Page = .welcome, picked: Set<Tool>? = nil, steps: [Tool] = [], sentOpen: Bool = false) {
        (self.client, self.finish, self.raise, self.sentOpen) = (client, finish, raise, sentOpen)
        _page = State(initialValue: page)
        _steps = State(initialValue: steps)
        // Nothing is picked for a new user, so the choice is theirs
        _picked = State(initialValue: picked ?? (client.savedTools == nil && (client.isNew || client.helper == .missing && client.used.isEmpty) ? [] : Set(client.tools)))
    }

    private var needsHelper: Bool { client.helper != .ready || client.helperOutdated }
    private var lit: Set<Tool> {
        switch page {
        case .welcome: Set(Tool.allCases)
        case .tool(let tool): picked.filter(client.isSetUp).union([tool])
        default: picked
        }
    }

    private var small: Bool { page == .tools || page == .done } // they need the room

    var body: some View {
        VStack(spacing: 0) {
            Lanes(lit: lit, small: small).frame(height: small ? 152 : 280)
            Group {
                switch page {
                case .welcome: welcome
                case .tools: tools
                case .helper: helper
                case .others: otherApps
                case .tool(let tool): step(tool)
                case .done: done
                }
            }
            .id(page) // one step replaces another, rather than changing in place
            .padding(.horizontal, 40)
            .frame(maxHeight: .infinity, alignment: .top)
            .transition(still ? .opacity : .asymmetric(insertion: .offset(x: 32).combined(with: .opacity), removal: .offset(x: -32).combined(with: .opacity)))
            if let error = client.error {
                Label(error, systemImage: "exclamationmark.triangle").font(.callout).lineLimit(3).help(error)
                    .padding(.horizontal, 40).padding(.bottom, 20)
            }
        }
        .controlSize(.large)
        .frame(width: 480, height: 600)
        .background(Color(nsColor: .windowBackgroundColor))
        // Not the launch and quit notifications, which leave out menu bar apps
        .onReceive(NSWorkspace.shared.publisher(for: \.runningApplications).receive(on: DispatchQueue.main)) { apps in
            withAnimation(.smooth) { others = OtherVPNApps.among(apps) }
            if page == .others, others.isEmpty { startSteps() }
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
        .onChange(of: client.status.warpWorks) { _, ready in if ready { complete(.warp) } }
        .onChange(of: client.server?.host) { _, host in if host != nil { complete(.special) } }
        .onChange(of: client.status.openvpnProfiles) { old, new in if new.count > old.count { complete(.openvpn) } }
        .onChange(of: client.status.tailscaleState) { _, state in
            if page == .tool(.tailscale), state == "Running" { complete(.tailscale); raise() }
        }
    }

    private func go(_ to: Page) {
        client.error = nil
        withAnimation(still ? .easeOut(duration: 0.15) : .smooth(duration: 0.4)) { page = to; worked = nil; waiting = false }
    }

    private func next() {
        if needsHelper { go(.helper) } else if page != .others && !others.isEmpty { go(.others) } else { startSteps() }
    }

    private func startSteps() {
        steps = Tool.allCases.filter { picked.contains($0) && !client.isSetUp($0) }
        go(steps.first.map(Page.tool) ?? .done)
    }

    private func after(_ tool: Tool) {
        let rest = steps.drop { $0 != tool }.dropFirst()
        go(rest.first.map(Page.tool) ?? .done)
    }

    private func complete(_ tool: Tool) {
        guard page == .tool(tool), worked == nil else { return }
        withAnimation(still ? .easeOut(duration: 0.15) : .spring(duration: 0.4, bounce: 0.35)) { worked = tool }
        Task {
            try? await Task.sleep(for: .seconds(0.9))
            if page == .tool(tool) { after(tool) }
        }
    }

    private func words(_ title: String, _ detail: String) -> some View {
        VStack(spacing: 8) {
            Text(title).font(.title.weight(.semibold)).accessibilityAddTraits(.isHeader)
            Text(detail).font(.body).foregroundStyle(.secondary)
        }
        .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
    }

    private func success(_ text: String) -> some View {
        Label(text, systemImage: "checkmark.circle.fill").foregroundStyle(.green).font(.headline)
            .transition(still ? .opacity : .scale(scale: 0.8).combined(with: .opacity))
    }

    private var welcome: some View {
        VStack(spacing: 32) {
            words("All your VPNs, side by side", "Pick the tools you use, and Tailguard runs them at the same time. Setup takes about a minute.")
            Button("Get Started") { go(.tools) }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
        }
    }

    private var tools: some View {
        VStack(spacing: 18) {
            words("Choose your tools", "Tailguard shows only these. You can change them at any time.")
            VStack(spacing: 6) {
                ForEach(Tool.allCases) { tool in
                    ToolCard(tool: tool, picked: picked.contains(tool)) { picked.formSymmetricDifference([tool]) }
                }
            }
            Button(picked.isEmpty ? "Continue" : "Continue with \(picked.count)") { if client.choose(picked) { next() } }
                .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(picked.isEmpty)
                .contentTransition(still ? .identity : .numericText()).animation(.smooth(duration: 0.2), value: picked.count)
        }
    }

    private var helper: some View {
        VStack(spacing: 32) {
            words("Install the helper", "A small background helper runs your connections. macOS will ask for an administrator password.")
            if !needsHelper {
                success("Installed")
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
                Button("Not Now") { startSteps() }
                Button(one ? "Quit \(names[0])" : "Quit All") { others.forEach { $0.terminate() } }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
    }

    private func step(_ tool: Tool) -> some View {
        let problem = tool == .tailscale ? client.status.tailscaleError : tool == .warp && client.status.warpActive ? client.status.wireguardError : ""
        return VStack(spacing: 28) {
            if steps.count > 1 {
                HStack(spacing: 6) {
                    ForEach(steps) { one in
                        Capsule().fill(one == tool ? AnyShapeStyle(tool.pane.color) : AnyShapeStyle(.quaternary)).frame(width: one == tool ? 20 : 6, height: 6)
                    }
                }
                .accessibilityElement().accessibilityLabel("Step \((steps.firstIndex(of: tool) ?? 0) + 1) of \(steps.count)")
            }
            switch tool {
            case .wireguard: words("Add your WireGuard config", "Your VPN provider’s website has one to download. It is a file that ends in .conf.")
            case .warp: words("Set up Cloudflare WARP", client.status.warp ? "This Mac is registered with Cloudflare. WARP still has to connect." : "It’s free and needs no account. This Mac gets registered with Cloudflare, and WARP turns on.")
            case .tailscale: words("Log in to Tailscale", client.status.tailscaleState == "NeedsMachineAuth"
                ? "You’re logged in. An admin of this tailnet needs to approve this Mac."
                : waiting ? "Finish logging in on the page that opens in your browser." : "Your browser opens to log in, and your devices show up here.")
            case .special: words("Add your work or school server", "Pick its type, then type the address you’d use in its own app.")
            case .openvpn: words("Add your OpenVPN profile", "Your work, school or own server gives you one. It is a file that ends in .ovpn.")
            }
            if worked == tool {
                success(tool == .tailscale ? "Connected" : tool == .warp && client.status.warpActive ? "Turned on" : "Added")
            } else if client.busy || problem.isEmpty && (tool == .warp && client.status.warpActive || waiting && client.status.tailscaleState != "NeedsLogin") {
                ProgressView().controlSize(.small)
            } else {
                VStack(spacing: 16) {
                    if !problem.isEmpty {
                        Label(problem.sentence, systemImage: "exclamationmark.triangle").font(.callout).fixedSize(horizontal: false, vertical: true)
                    }
                    action(tool)
                }
            }
            if worked == nil {
                Button("Skip for now") {
                    client.forgetPendingLogin()
                    after(tool)
                }.buttonStyle(.plain).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func action(_ tool: Tool) -> some View {
        switch tool {
        case .wireguard: main("Import Config…") { client.importProfiles() }
        case .warp:
            if client.status.warpActive { main("Try Again") { client.send("reconnect") } } else { main("Set Up WARP…") { client.setWARP(true) } }
        case .tailscale:
            main(!client.status.tailscaleError.isEmpty ? "Try Again" : waiting ? "Open Page Again" : "Log In…") {
                client.startTailscale()
                waiting = true
            }
        case .special:
            Menu("Choose Type…") {
                ForEach(VPNKind.allCases, id: \.self) { kind in
                    Button("\(kind.title)\(kind.beta ? " (Beta)" : "")…") { client.typeServer(kind) }
                }
            }
            .menuStyle(.button).buttonStyle(.borderedProminent).fixedSize()
        case .openvpn: main("Import Profile…") { client.importProfiles(.openvpn) }
        }
    }

    private func main(_ title: String, _ action: @escaping () -> Void) -> some View {
        Button(title, action: action).buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
    }

    private var done: some View {
        let left = Tool.allCases.filter { picked.contains($0) && !client.isSetUp($0) }
        let down = client.status.down.filter { picked.contains($0) && !left.contains($0) }
        return VStack(spacing: 24) {
            words(left.isEmpty && down.isEmpty ? "You’re all set" : "Ready when you are",
                  "Tailguard lives in the menu bar, behind the shield. Click it to turn your tools on."
                    + (left.isEmpty ? "" : " \(left.map(\.title).formatted(.list(type: .and))) still \(left.count == 1 ? "needs" : "need") setting up there.")
                    + (down.isEmpty ? "" : " \(down.map(\.title).formatted(.list(type: .and))) \(down.count == 1 ? "is" : "are") not connected yet."))
            if Telemetry.isOffered {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle(isOn: $shareStats) {
                        Text("Share usage statistics").frame(maxWidth: .infinity, alignment: .leading)
                        Text("Once a day: the version, your macOS version and the tools you chose. No addresses, names or IDs.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .toggleStyle(.switch).controlSize(.small).accessibilityLabel("Share usage statistics")
                    WhatIsSent(tools: client.tools, open: sentOpen)
                }
                .padding(12).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 12))
            }
            Button("Open Tailguard") {
                if Telemetry.isOffered { UserDefaults.standard.set(true, forKey: Telemetry.noticedKey) } // closing the window instead leaves it to the panel
                finish()
            }
            .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
        }
    }
}

/// The app icon with one lane per tool running through it. They draw in once, and after that only move when a tool is picked.
private struct Lanes: View {
    let lit: Set<Tool>, small: Bool
    @State private var drawn = false
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        ZStack {
            VStack(spacing: small ? 12 : 18) {
                ForEach(Array(Tool.allCases.enumerated()), id: \.element) { i, tool in
                    Capsule().fill(.quaternary).overlay {
                        // Runs through from the left when picked
                        Capsule().fill(tool.pane.color.gradient).scaleEffect(x: lit.contains(tool) || still ? 1 : 0, anchor: .leading).opacity(lit.contains(tool) ? 1 : 0)
                            .animation(still ? .easeOut(duration: 0.15) : .smooth(duration: 0.45), value: lit)
                    }
                    .frame(height: 4)
                    .scaleEffect(x: drawn ? 1 : 0, anchor: .leading)
                    .animation(still ? nil : .smooth(duration: 0.8).delay(0.15 + Double(i) * 0.1), value: drawn)
                }
            }
            .mask { LinearGradient(stops: [.init(color: .clear, location: 0), .init(color: .black, location: 0.25), .init(color: .black, location: 0.75), .init(color: .clear, location: 1)], startPoint: .leading, endPoint: .trailing) }
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 128, height: 128)
                .scaleEffect(drawn ? small ? 0.72 : 1 : 0.8).opacity(drawn ? 1 : 0)
                .animation(still ? nil : .spring(duration: 0.6, bounce: 0.3), value: drawn)
        }
        .padding(.top, 16)
        .onAppear { drawn = true }
        .accessibilityHidden(true)
    }
}
