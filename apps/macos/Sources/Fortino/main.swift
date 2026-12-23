// Fortino menu-bar app. Unprivileged: all VPN work happens in fortinod.

import AppKit
import FortinoKit
import SwiftUI

struct FortinoApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel()
    @Environment(\.openWindow) private var openWindow
    @AppStorage(MenuBarItem.visibleKey) private var showMenuBarItem = true

    var body: some Scene {
        Window("Profiles", id: "profiles") {
            ProfilesWindow(model: model)
                .onAppear { delegate.showProfiles = showProfiles }
                .task {
                    let env = ProcessInfo.processInfo.environment
                    let ids = env["FORTINO_DEBUG_OPEN"]?.split(separator: ",").map(String.init) ?? []
                    for id in ids where id != "profiles" { openWindow(id: id) }
                    // Development aid for scripts/screenshots.sh: a fixed appearance for this app
                    // only, and the windows in front so they are drawn active.
                    switch env["FORTINO_DEBUG_APPEARANCE"] {
                    case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
                    case "light": NSApp.appearance = NSAppearance(named: .aqua)
                    default: break
                    }
                    if !ids.isEmpty {
                        NSApp.activate(ignoringOtherApps: true)
                        // `org.fortino.debug.front` with a window title brings that window to
                        // the front; "menu" opens the menu-bar panel, as a click would; "close"
                        // closes the app's windows; "connect" connects the selected profile, as
                        // its Connect button would.
                        DistributedNotificationCenter.default().addObserver(
                            forName: .init("org.fortino.debug.front"), object: nil, queue: .main
                        ) { note in
                            let title = note.object as? String
                            MainActor.assumeIsolated {
                                NSApp.activate(ignoringOtherApps: true)
                                if title == "menu" {
                                    debugStatusButton()?.performClick(nil)
                                } else if title == "connect" {
                                    model.connect()
                                } else if title == "close" {
                                    for w in NSApp.windows where w.styleMask.contains(.titled) {
                                        w.close()
                                    }
                                } else {
                                    NSApp.windows.first { $0.title == title }?.makeKeyAndOrderFront(nil)
                                }
                            }
                        }
                    }
                }
        }
        .commands { FortinoCommands(model: model, updater: delegate.updater) }

        // Settings → General can take the item out of the menu bar.
        MenuBarExtra(isInserted: $showMenuBarItem) {
            MenuView(model: model, service: delegate.service, updater: delegate.updater)
        } label: {
            MenuBarIcon(state: model.state)
                .onAppear { delegate.showProfiles = showProfiles }
        }
        .menuBarExtraStyle(.window)

        // Reached from the File menu and the Profiles window, so not listed in the Window menu.
        Window("Import Profiles", id: "import") {
            ImportWindow(model: model)
        }
        .defaultSize(width: 680, height: 640)
        .commandsRemoved()
        Window("Enroll with EMS", id: "enrollment") {
            EnrollmentWindow(model: model)
        }
        .commandsRemoved()
        Window("EMS Setup", id: "ems-setup") {
            EmsSetupWindow(model: model)
        }
        .defaultSize(width: 560, height: 640)
        .commandsRemoved()

        Settings {
            SettingsView(model: model, service: delegate.service, updater: delegate.updater)
        }

        // Development aid: the menu content in a normal window (see FORTINO_DEBUG_OPEN).
        Window("Menu Preview", id: "menu-preview") {
            MenuView(model: model, service: delegate.service, updater: delegate.updater)
        }
        .windowResizability(.contentSize)
        .commandsRemoved()
    }

    /// Opening Fortino again (Finder, Spotlight) shows the Profiles window, so the app stays
    /// reachable when the menu-bar item is hidden: by the setting or behind the notch. Handed to
    /// the delegate from whichever of the Profiles window and the menu-bar item appears first,
    /// since either may be absent.
    private func showProfiles() {
        openWindow(id: "profiles")
        NSApp.activate(ignoringOtherApps: true)
    }
}

/// Whether the menu-bar item is shown (Settings → General). On by default.
enum MenuBarItem {
    static let visibleKey = "showMenuBarItem"

    static var isVisible: Bool {
        UserDefaults.standard.object(forKey: visibleKey) as? Bool ?? true
    }
}

/// The menu-bar item's button, for the debug hook above.
@MainActor
private func debugStatusButton() -> NSStatusBarButton? {
    func find(_ v: NSView) -> NSStatusBarButton? {
        if let b = v as? NSStatusBarButton { return b }
        return v.subviews.lazy.compactMap(find).first
    }
    return NSApp.windows.lazy.compactMap { $0.contentView.flatMap(find) }.first
}

/// File and Help menu items for the actions that used to crowd the menu-bar panel.
struct FortinoCommands: Commands {
    let model: AppModel
    @ObservedObject var updater: AppUpdater
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button("Check for Updates…") { updater.checkForUpdates() }
                .disabled(!updater.canCheckForUpdates)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Profile") {
                model.newProfileRequested = true
                show("profiles")
            }
            .keyboardShortcut("n")
            Button("Import Profiles…") { show("import") }
                .keyboardShortcut("i", modifiers: [.command, .shift])
            Button("Export to FortiClient…") { Task { await model.exportProfiles() } }
            Divider()
            Button("EMS Setup…") {
                model.emsSetupProfileId = nil
                show("ems-setup")
            }
            Button("Enroll with EMS Package…") {
                model.emsSetupProfileId = nil
                show("enrollment")
            }
        }
        CommandGroup(replacing: .help) {
            Button("Open Service Log in Console") { ServiceLog.openInConsole() }
            Button("Show Service Log in Finder") { ServiceLog.revealInFinder() }
        }
    }

    private func show(_ id: String) {
        openWindow(id: id)
        NSApp.activate(ignoringOtherApps: true)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let service = VPNService()
    let updater = AppUpdater()
    /// Opens the Profiles window; set by the app once one of its views appears.
    var showProfiles: (() -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        service.ensureRegistered()
        updater.start()
        _ = OptionKey.shared
        // The Dock icon is shown only while an app window is open; otherwise Fortino lives in the
        // menu bar alone, like other menu-bar apps.
        let center = NotificationCenter.default
        center.addObserver(forName: NSWindow.didBecomeKeyNotification, object: nil, queue: .main) { note in
            MainActor.assumeIsolated {
                if let window = note.object as? NSWindow, Self.isAppWindow(window) {
                    NSApp.setActivationPolicy(.regular)
                }
            }
        }
        center.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { note in
            let closing = note.object as? NSWindow
            // The closing window is still listed as visible; check once it is gone.
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    Self.hideFromDockIfNoWindows(except: closing)
                }
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    /// Opening the app while it runs (Finder, Spotlight, `open`) shows the Profiles window when
    /// none is open.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        let open = NSApp.windows.contains { Self.isAppWindow($0) && $0.isVisible }
        guard !open else { return false }
        // Not set yet: no view has appeared, so let SwiftUI open its default window.
        guard let showProfiles else { return true }
        showProfiles()
        return false
    }

    /// "Quit" from the Dock closes the windows and leaves Fortino in the menu bar. Quit from the
    /// menu-bar menu, the app menu, logout and shutdown still terminate, and so does the Dock when
    /// the menu-bar item is hidden: there is nothing to leave behind.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard Self.isQuitFromDock(), MenuBarItem.isVisible else { return .terminateNow }
        for window in NSApp.windows where Self.isAppWindow(window) && window.isVisible {
            window.close()
        }
        NSApp.setActivationPolicy(.accessory)
        return .terminateCancel
    }

    /// Ordinary titled windows (Profiles, Import, …); not the menu-bar popover or panels.
    private static func isAppWindow(_ window: NSWindow) -> Bool {
        window.styleMask.contains(.titled) && !(window is NSPanel) && window.canBecomeMain
    }

    private static func hideFromDockIfNoWindows(except closing: NSWindow?) {
        let open = NSApp.windows.contains { $0 !== closing && isAppWindow($0) && $0.isVisible }
        if !open { NSApp.setActivationPolicy(.accessory) }
    }

    private static func isQuitFromDock() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              event.eventClass == kCoreEventClass, event.eventID == kAEQuitApplication,
              let pid = event.attributeDescriptor(forKeyword: keySenderPIDAttr)?.int32Value
        else { return false }
        return NSRunningApplication(processIdentifier: pid)?.bundleIdentifier == "com.apple.dock"
    }
}

if CommandLine.arguments.dropFirst().first == "--enroll-dmg" {
    let args = Array(CommandLine.arguments.dropFirst(2))
    guard args.count == 1 || (args.count == 2 && args[1] == "--approve-server") else {
        FileHandle.standardError.write(Data("Usage: Fortino --enroll-dmg FILE [--approve-server]\n".utf8))
        exit(2)
    }
    do {
        let package = try EnrollmentPackage.read(URL(fileURLWithPath: args[0]))
        let client = try DaemonClient(path: ProcessInfo.processInfo.environment["FORTINO_SOCKET"] ?? defaultSocketPath)
        _ = try await client.hello()
        var result = try await client.enroll(package)
        if result.status == "approval-required" {
            guard args.count == 2 else {
                throw ProtoError(code: "permission_denied", message: "To approve \(package.address) on this Mac, repeat with --approve-server.")
            }
            print("Approving \(package.address) for enrollment.")
            try EnrollmentApproval(package: package).requestInTerminal()
            result = try await client.enroll(package)
        }
        print("EMS: \(result.status), stored rules: \(result.rules)")
        exit(result.status == "approval-required" ? 1 : 0)
    } catch {
        FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
        exit(1)
    }
} else {
    // macOS puts a new status item to the left of all existing ones and remembers where the user
    // drags it under this key. On a crowded menu bar that leftmost slot is covered by the active
    // app's menus (ours included: the Profiles window opens at launch), so a fresh install shows
    // no icon. Seed a position near the clock once; a user's later drag overwrites it.
    let positionKey = "NSStatusItem Preferred Position Item-0"
    if UserDefaults.standard.object(forKey: positionKey) == nil {
        UserDefaults.standard.set(1, forKey: positionKey)
    }
    FortinoApp.main()
}
