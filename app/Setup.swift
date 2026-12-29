// What a new user sees in the panel until something is set up: install the helper, quit other VPN apps, pick a VPN.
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
    @ObservedObject var client: Client
    let skip: () -> Void
    @State private var others = OtherVPNApps.among(NSWorkspace.shared.runningApplications)
    @State private var keepOthers = false

    var body: some View {
        Group {
            if client.helper == .missing {
                InstallStep(client: client)
            } else if !others.isEmpty && !keepOthers {
                QuitStep(names: Set(others.compactMap(\.localizedName)).sorted(), quit: { others.forEach { $0.terminate() } }, skip: { keepOthers = true })
            } else {
                PickStep(client: client, skip: skip)
            }
        }
        // Not the launch and quit notifications, which leave out menu bar apps
        .onReceive(NSWorkspace.shared.publisher(for: \.runningApplications).receive(on: DispatchQueue.main)) { others = OtherVPNApps.among($0) }
    }
}

private struct StepText: View {
    let title: String, detail: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
            Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct InstallStep: View {
    @ObservedObject var client: Client
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            StepText(title: "Set up Tailguard", detail: "Tailguard uses a small background helper to run your VPNs side by side. macOS will ask for an administrator password to install it.")
            Button("Install Helper…") { client.helperCommand("install") }
                .buttonStyle(.borderedProminent).disabled(client.busy)
        }
    }
}

struct QuitStep: View {
    let names: [String]
    let quit: () -> Void, skip: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            StepText(title: "Quit your other VPN apps",
                     detail: "\(names.formatted(.list(type: .and))) \(names.count == 1 ? "is" : "are") open and can stop Tailguard from working. Also turn off opening at login in \(names.count == 1 ? "its" : "their") settings.")
            HStack {
                Button(names.count == 1 ? "Quit \(names[0])" : "Quit All", action: quit).buttonStyle(.borderedProminent)
                Button("Continue Anyway", action: skip)
            }
        }
    }
}

struct PickStep: View {
    @ObservedObject var client: Client
    let skip: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            StepText(title: "What do you want to use first?", detail: "You can add the others at any time.")
            VStack(spacing: 6) {
                Button { client.importProfiles() } label: {
                    Choice(icon: "lock.shield", title: "WireGuard", detail: "Import a config from your VPN")
                }
                Button { client.startTailscale() } label: {
                    Choice(icon: "laptopcomputer.and.iphone", title: "Tailscale", detail: "Log in to reach your own devices")
                }
                Menu {
                    ForEach(VPNKind.allCases, id: \.self) { kind in
                        Button("\(kind.title)\(kind.beta ? " (Beta)" : "")…") { client.typeServer(kind) }
                    }
                } label: {
                    Choice(icon: "building.2", title: "Work or school VPN", detail: "Cisco, GlobalProtect or Fortinet")
                }
                .menuStyle(.button)
            }
            .buttonStyle(.plain).disabled(client.busy)
            Button("Skip", action: skip).buttonStyle(.plain).font(.callout).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
        }
    }
}

private struct Choice: View {
    let icon: String, title: String, detail: String
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon).font(.title3).foregroundStyle(.tint).frame(width: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.body.weight(.medium))
                Text(detail).font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
        }
        .padding(10).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8)).contentShape(.rect)
    }
}
