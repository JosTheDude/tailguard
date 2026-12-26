import SwiftUI

#if !SNAPSHOT
@main
#endif
struct TailguardApp: App {
    @StateObject private var client: Client = {
        let c = Client()
        c.connect()
        return c
    }()

    var body: some Scene {
        MenuBarExtra {
            Popover(client: client)
        } label: {
            Image(systemName: client.helper == .ready ? client.status.symbol : "shield.slash")
                .accessibilityLabel("Tailguard: \(client.status.title)")
        }
        .menuBarExtraStyle(.window)
    }
}
