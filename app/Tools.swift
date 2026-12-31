// The tools: what Tailguard can connect with. People pick theirs, and the panel, Settings and setup show only those.
import SwiftUI

/// The raw values are saved in preferences.
enum Tool: String, CaseIterable, Identifiable {
    case wireguard, warp, tailscale, openvpn, special
    var id: Self { self }

    var title: String {
        switch self {
        case .wireguard: "WireGuard"
        case .warp: "Cloudflare WARP"
        case .tailscale: "Tailscale"
        case .special: "Special"
        case .openvpn: "OpenVPN"
        }
    }
    var detail: String {
        switch self {
        case .wireguard: "Browse through your own VPN provider"
        case .warp: "Browse through Cloudflare, free"
        case .tailscale: "Reach your own devices anywhere"
        case .special: "Cisco, GlobalProtect or Fortinet at work or school"
        case .openvpn: "Reach a network with an .ovpn file"
        }
    }
    var beta: Bool { self == .warp || self == .openvpn }
    var pane: Pane {
        switch self {
        case .wireguard: .wireguard
        case .warp: .warp
        case .tailscale: .tailscale
        case .special: .cisco
        case .openvpn: .openvpn
        }
    }

    static let original: Set<Tool> = [.wireguard, .tailscale, .special]

    /// What someone picked, or without a pick what they have used, or the original three when that is unknown.
    static func chosen(_ saved: [String]?, used: Set<Tool>) -> Set<Tool> {
        saved.map { Set($0.compactMap(Tool.init)) } ?? (used.isEmpty ? original : used)
    }
}

extension Status {
    var on: Set<Tool> {
        var tools = Set<Tool>()
        if wireguard { tools.insert(warpActive ? .warp : .wireguard) }
        if tailscale { tools.insert(.tailscale) }
        if cisco { tools.insert(.special) }
        if openvpn { tools.insert(.openvpn) }
        return tools
    }
    /// The ones with something set up, on or not.
    var used: Set<Tool> {
        var tools = on
        if !profiles.isEmpty { tools.insert(.wireguard) }
        if warp { tools.insert(.warp) }
        if accounts.contains(where: { !$0.login.isEmpty }) { tools.insert(.tailscale) }
        if ciscoKept { tools.insert(.special) }
        if !openvpnProfiles.isEmpty { tools.insert(.openvpn) }
        return tools
    }
    /// WARP is registered, and connected unless it was only added.
    var warpWorks: Bool { warp && (!warpActive || wireguardUp) }

    /// What happens to internet traffic when these are turned off.
    func warning(leaving: [Tool]) -> String {
        let carried = leaving.contains { ($0 == .wireguard || $0 == .warp) && fullTunnel || $0 == .tailscale && !exitNode.isEmpty }
        return !carried ? "" : privacy ? " Privacy mode will then block your internet traffic." : " Your internet traffic will then use your normal connection."
    }

    /// What is on but not working.
    var down: [Tool] {
        Tool.allCases.filter { tool in
            guard on.contains(tool) else { return false }
            return switch tool {
            case .wireguard, .warp: !wireguardUp
            case .tailscale: tailscaleState != "Running"
            case .special: !ciscoUp
            case .openvpn: !openvpnUp
            }
        }
    }
}

extension Client {
    var used: Set<Tool> { status.used.union(server == nil ? [] : [.special]) }

    /// What to show. A tool that is on is always there, so it can be turned off.
    var tools: [Tool] {
        let known = helper == .ready && !helperOutdated
        let chosen = Tool.chosen(savedTools, used: known ? used : []).union(status.on)
        return Tool.allCases.filter { chosen.contains($0) || $0 == .special && signingIn }
    }

    /// Without a pick, keeps the tools that someone already has, so that they stay when one of them is deleted.
    func keepTools() {
        guard savedTools == nil, helper == .ready, !helperOutdated, !used.isEmpty || UserDefaults.standard.bool(forKey: "setupSeen") else { return }
        let tools = Tool.chosen(nil, used: used)
        savedTools = Tool.allCases.filter(tools.contains).map(\.rawValue)
    }

    /// Saves the pick. Tools that go away are turned off first, if the user agrees, and keep their data.
    @discardableResult func choose(_ new: Set<Tool>) -> Bool {
        let leaving = Tool.allCases.filter { status.on.contains($0) && !new.contains($0) }
        if !leaving.isEmpty {
            let names = leaving.map(\.title).formatted(.list(type: .and)), one = leaving.count == 1, alert = NSAlert()
            alert.messageText = "Turn off \(names)?"
            alert.informativeText = "\(one ? "It is" : "They are") on now. Removing \(one ? "it" : "them") disconnects you, and keeps your profiles and logins for when you add \(one ? "it" : "them") back."
                + status.warning(leaving: leaving)
            alert.addButton(withTitle: "Turn Off and Remove")
            alert.addButton(withTitle: "Cancel")
            NSApp.activate(ignoringOtherApps: true)
            guard alert.runModal() == .alertFirstButtonReturn else { return false }
        }
        if signingIn && !new.contains(.special) { setCisco(false) }
        for tool in leaving {
            switch tool {
            case .wireguard: set("wireguard", false)
            case .warp: setWARP(false)
            case .tailscale: set("tailscale", false)
            case .special: setCisco(false)
            case .openvpn: setOpenVPN(false)
            }
        }
        savedTools = Tool.allCases.filter(new.contains).map(\.rawValue)
        if let tool = Tool.allCases.first(where: { $0.pane == pane }), !new.contains(tool) { pane = .tools }
        return true
    }
}

/// The coloured tile that stands for a pane or a tool.
struct Tile: View {
    let pane: Pane
    var size: CGFloat = 20
    var body: some View {
        Image(systemName: pane.symbol).font(.system(size: size * 0.55, weight: .medium)).foregroundStyle(.white)
            .frame(width: size, height: size).background(pane.color.gradient, in: .rect(cornerRadius: size / 4)).accessibilityHidden(true)
    }
}

/// A tool to pick, in setup.
struct ToolCard: View {
    let tool: Tool, picked: Bool
    let toggle: () -> Void
    @State private var hovered = false
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        Button(action: toggle) {
            HStack(spacing: 12) {
                Tile(pane: tool.pane, size: 30).opacity(picked || hovered ? 1 : 0.65)
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text(tool.title).font(.body.weight(.medium))
                        if tool.beta { BetaPill() }
                    }
                    Text(tool.detail).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer(minLength: 0)
                Image(systemName: picked ? "checkmark.circle.fill" : "circle").font(.title2)
                    .foregroundStyle(picked ? AnyShapeStyle(tool.pane.color) : AnyShapeStyle(.tertiary))
                    .scaleEffect(picked || still ? 1 : 0.85).accessibilityHidden(true)
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(picked ? AnyShapeStyle(tool.pane.color.opacity(0.12)) : AnyShapeStyle(.quaternary.opacity(hovered ? 0.9 : 0.5)), in: .rect(cornerRadius: 12))
            .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(tool.pane.color.opacity(picked ? 0.6 : 0), lineWidth: 1.5) }
            .contentShape(.rect)
        }
        .buttonStyle(Springy())
        .onHover { hovered = $0 }
        .animation(still ? nil : .spring(duration: 0.35, bounce: 0.45), value: picked)
        .animation(.smooth(duration: 0.2), value: hovered)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(tool.title)\(tool.beta ? ", beta" : ""). \(tool.detail)")
        .accessibilityAddTraits(picked ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction(.default, toggle)
    }
}

/// Gives a little under the pointer.
struct Springy: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var still
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.scaleEffect(configuration.isPressed && !still ? 0.97 : 1)
            .animation(.spring(duration: 0.3, bounce: 0.5), value: configuration.isPressed)
    }
}

/// A button that turns into a checkmark for a moment once the request it sent has worked.
struct ConfirmButton: View {
    let title: String, op: String
    @ObservedObject var client: Client
    let action: () -> Void
    @State private var before: Int? // successes when it was pressed, until that request ends
    @State private var confirmed = false
    @Environment(\.accessibilityReduceMotion) private var still

    init(_ title: String, _ client: Client, op: String, action: @escaping () -> Void) { (self.title, self.client, self.op, self.action) = (title, client, op, action) }

    private var done: Int { client.succeeded[op] ?? 0 }

    var body: some View {
        Button {
            before = done
            action()
            if !client.busy { before = nil } // cancelled, so nothing was sent
        } label: {
            // Both are always there, so the button keeps its size
            Text(title).opacity(confirmed ? 0 : 1).overlay {
                Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(.green)
                    .scaleEffect(confirmed || still ? 1 : 0.4).opacity(confirmed ? 1 : 0)
            }
        }
        .accessibilityLabel(confirmed ? "\(title), done" : title)
        .onChange(of: client.busy) { _, busy in
            guard !busy, let was = before else { return }
            before = nil
            guard done > was else { return }
            withAnimation(still ? .easeOut(duration: 0.15) : .spring(duration: 0.35, bounce: 0.4)) { confirmed = true }
            Task {
                try? await Task.sleep(for: .seconds(1.3))
                withAnimation(.smooth(duration: 0.25)) { confirmed = false }
            }
        }
    }
}

/// Shows the exact statistics that would be sent, so nobody has to take our word for it.
struct WhatIsSent: View {
    let tools: [Tool]
    @State var open = false
    @Environment(\.accessibilityReduceMotion) private var still
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(still ? nil : .smooth(duration: 0.25)) { open.toggle() } } label: {
                HStack(spacing: 4) {
                    Text("See what’s sent")
                    Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).rotationEffect(.degrees(open ? 90 : 0))
                }
                .font(.callout).foregroundStyle(.tint).contentShape(.rect)
            }
            .buttonStyle(.plain).accessibilityValue(open ? "Expanded" : "Collapsed")
            if open {
                Text(Telemetry.example(tools: tools.map(\.rawValue))).font(.caption.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(8).frame(maxWidth: .infinity, alignment: .leading).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8))
                    .transition(.opacity)
            }
        }
    }
}

/// Once, for people who had Tailguard before it had statistics. Setup tells new users.
struct StatsNotice: View {
    let tools: [Tool]
    @AppStorage(Telemetry.noticedKey) private var noticed = false
    @AppStorage(Telemetry.key) private var share = true
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Usage statistics are on").font(.headline)
            Text("Once a day: the version, your macOS version and the tools you chose. No addresses, names or IDs. Nothing has been sent yet.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            WhatIsSent(tools: tools)
            HStack {
                Button("Turn Off") { share = false; noticed = true }
                Spacer()
                Button("OK") { noticed = true }.buttonStyle(.borderedProminent)
            }
            .controlSize(.small)
        }
        .padding(12).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 10))
    }
}
