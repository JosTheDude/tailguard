import Combine
import SwiftUI

#if !SNAPSHOT
@main
#endif
struct TailguardApp: App {
    @NSApplicationDelegateAdaptor private var menuBar: MenuBar

    // The app has no windows, but SwiftUI needs a scene. Its menus make Copy work in the popover.
    var body: some Scene {
        Settings { EmptyView() }.commands { CommandGroup(replacing: .appSettings) {} }
    }
}

/// An NSPopover rather than MenuBarExtra, whose window can keep an old size when the content changes.
@MainActor final class MenuBar: NSObject, NSApplicationDelegate {
    let client = Client()
    let popover = NSPopover()
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private var updates: AnyCancellable?

    func applicationDidFinishLaunching(_: Notification) {
        let content = NSHostingController(rootView: Popover(client: client))
        content.sizingOptions = .preferredContentSize
        popover.contentViewController = content
        popover.behavior = .transient
        popover.animates = false
        item.button?.target = self
        item.button?.action = #selector(toggle)
        item.button?.sendAction(on: .leftMouseDown)
        updates = client.$status.combineLatest(client.$helper).sink { [weak self] status, helper in
            self?.item.button?.image = NSImage(systemSymbolName: helper == .ready ? status.symbol : "shield.slash",
                                               accessibilityDescription: "Tailguard: \(status.title)")
        }
        client.connect()
    }

    @objc func toggle() {
        guard let button = item.button else { return }
        if popover.isShown { return popover.performClose(nil) }
        client.opened()
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }
}
