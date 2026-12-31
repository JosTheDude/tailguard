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
@MainActor final class MenuBar: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let client = Client()
    let popover = NSPopover()
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private var updates: AnyCancellable?
    private var setup: NSWindow?
    private var checkedSetup = false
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
            if helper == .ready { DispatchQueue.main.async { self?.offerSetup() } } // after the client has its new values
        }
        client.openSettings = { [weak self] in self?.showSettings($0) }
        client.openSetup = { [weak self] in self?.showSetup() }
        client.connect()
        if client.helper == .missing { offerSetup() }
    }

    /// Once per launch, for someone who has nothing set up and has not closed the setup window before.
    private func offerSetup() {
        guard !checkedSetup else { return }
        checkedSetup = true
        if client.helper == .missing || client.isNew && !UserDefaults.standard.bool(forKey: "setupSeen") { showSetup() }
    }

    func showSetup() {
        popover.performClose(nil)
        if setup == nil {
            let content = NSHostingController(rootView: Setup(client: client, finish: { [weak self] in
                self?.setup?.close()
                self?.toggle()
            }, raise: { [weak self] in self?.showSetup() }))
            content.safeAreaRegions = [] // or the window grows by the height of its title bar
            let window = NSWindow(contentViewController: content)
            window.styleMask = [.titled, .closable, .fullSizeContentView]
            window.titlebarAppearsTransparent = true
            window.titleVisibility = .hidden
            window.title = "Set Up Tailguard"
            for button in [NSWindow.ButtonType.miniaturizeButton, .zoomButton] { window.standardWindowButton(button)?.isHidden = true }
            window.isMovableByWindowBackground = true
            window.isReleasedWhenClosed = false
            window.delegate = self
            window.center()
            setup = window
        }
        NSApp.activate(ignoringOtherApps: true)
        setup?.makeKeyAndOrderFront(nil)
        setup?.orderFrontRegardless() // macOS does not always let an app take the focus
    }

    func windowWillClose(_: Notification) {
        setup = nil
        client.forgetPendingLogin()
        if client.helper == .ready { UserDefaults.standard.set(true, forKey: "setupSeen") }
        client.keepTools()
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
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }
}
