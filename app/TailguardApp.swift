import Combine
import SwiftUI

#if !SNAPSHOT
@main
#endif
struct TailguardApp: App {
    @NSApplicationDelegateAdaptor private var menuBar: MenuBar

    // MenuBar opens the windows, but SwiftUI needs a scene. Its menus make Copy work in them.
    var body: some Scene {
        Settings { EmptyView() }.commands { 
            CommandGroup(replacing: .appSettings) { Button("Settings…") { menuBar.showSettings(menuBar.client.pane) }.keyboardShortcut(",") }
         }
    }
}

/// An NSPopover rather than MenuBarExtra, whose window can keep an old size when the content changes.
@MainActor final class MenuBar: NSObject, NSApplicationDelegate {
    let client = Client()
    let popover = NSPopover()
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private var updates: AnyCancellable?
    private var settingUp = false
    private lazy var settings: NSWindow = {
        let content = NSHostingController(rootView: SettingsView(client: client))
        content.sceneBridgingOptions = [.title, .toolbars]
        let window = NSWindow(contentViewController: content)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.setContentSize(NSSize(width: 700, height: 520))
        window.isReleasedWhenClosed = false
        window.title = client.pane.rawValue
        window.center()
        window.setFrameAutosaveName("Settings")
        return window
    }()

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
            if helper == .ready, self?.settingUp == true { self?.showSetup() } // the password prompt closed the panel
        }
        client.openSettings = { [weak self] in self?.showSettings($0) }
        client.connect()
        settingUp = client.helper == .missing || UserDefaults.standard.bool(forKey: "showSetup")
        if client.helper == .missing { showSetup() }
    }

    /// A new user may not notice a menu bar icon, so the panel opens itself. It waits for macOS to place the icon.
    private func showSetup() {
        if client.helper != .missing { settingUp = false }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            if !self.popover.isShown { self.toggle() }
            self.popover.behavior = .semitransient // a transient one closes at once if macOS does not give the app focus
        }
    }

    /// Opening the app again while it runs, which also helps when the menu bar icon is hidden.
    func applicationShouldHandleReopen(_: NSApplication, hasVisibleWindows _: Bool) -> Bool {
        showSettings(client.pane)
        return false
    }

    func showSettings(_ pane: Pane) {
        popover.performClose(nil)
        client.pane = pane
        client.opened()
        NSApp.activate(ignoringOtherApps: true)
        settings.makeKeyAndOrderFront(nil)
    }

    @objc func toggle() {
        guard let button = item.button else { return }
        if popover.isShown { return popover.performClose(nil) }
        client.opened()
        NSApp.activate(ignoringOtherApps: true)
        popover.behavior = .transient
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }
}
