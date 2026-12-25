import AppKit
import Security
import ServiceManagement

// MARK: - Keychain

enum Keychain {
    static let service = "io.github.neerajk18.fortivpn"
    static func get(_ account: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: account, kSecReturnData as String: true]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
    static func set(_ account: String, _ value: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                   kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }
}

// MARK: - Settings

struct Settings {
    static let d = UserDefaults.standard
    static var host: String { get { d.string(forKey: "host") ?? "" } set { d.set(newValue, forKey: "host") } }
    static var port: String { get { d.string(forKey: "port") ?? "4433" } set { d.set(newValue, forKey: "port") } }
    static var username: String { get { d.string(forKey: "username") ?? "" } set { d.set(newValue, forKey: "username") } }
    static var cert: String { get { d.string(forKey: "cert") ?? "" } set { d.set(newValue, forKey: "cert") } }
    static var password: String { Keychain.get(username) ?? "" }
}

// MARK: - VPN controller

enum State { case disconnected, connecting, connected, failed(String), external }

final class VPN {
    static let binary = FileManager.default.fileExists(atPath: "/opt/homebrew/bin/openfortivpn")
        ? "/opt/homebrew/bin/openfortivpn" : "/usr/local/bin/openfortivpn"
    static let sudoersPath = "/etc/sudoers.d/fortivpn-app"
    var onChange: (() -> Void)?
    private(set) var state: State = .disconnected { didSet { DispatchQueue.main.async { self.onChange?() } } }
    private var proc: Process?
    private var wantConnected = false
    private var log = ""
    var lastLog: String { log }

    var supportDir: URL {
        let u = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("FortiVPN")
        try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return u
    }

    /// `sudo -l` is unreliable (it can report "allowed" while a real run still asks for a password),
    /// so check for the rule file this app installs instead.
    static let ruleVersion = 2   // bump when the sudoers rule changes
    static func sudoReady() -> Bool {
        FileManager.default.fileExists(atPath: sudoersPath) && UserDefaults.standard.integer(forKey: "sudoersVersion") >= ruleVersion
    }

    func connect() {
        if case .connecting = state { return }
        guard proc == nil else { return }
        guard VPN.sudoReady() else { state = .failed("Passwordless sudo not set up (menu → Set up admin access)"); return }
        guard !Settings.host.isEmpty, !Settings.username.isEmpty else { state = .failed("Open Settings… and enter gateway host and username"); return }
        let pw = Settings.password
        guard !pw.isEmpty else { state = .failed("No password saved (menu → Settings…)"); return }
        wantConnected = true; log = ""; state = .connecting; DispatchQueue.main.async { (NSApp.delegate as? AppDelegate)?.lastAlert = "" }

        let cfg = supportDir.appendingPathComponent("run-\(UUID().uuidString).conf")
        let body = "host = \(Settings.host)\nport = \(Settings.port)\nusername = \(Settings.username)\npassword = \(pw)\ntrusted-cert = \(Settings.cert)\n"
        FileManager.default.createFile(atPath: cfg.path, contents: Data(body.utf8), attributes: [.posixPermissions: 0o600])
        // Root reads the file at startup; remove it as soon as we can.
        DispatchQueue.global().asyncAfter(deadline: .now() + 4) { try? FileManager.default.removeItem(at: cfg) }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.arguments = ["-n", VPN.binary, "-c", cfg.path]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        pipe.fileHandleForReading.readabilityHandler = { [weak self] h in
            let data = h.availableData; guard !data.isEmpty, let s = String(data: data, encoding: .utf8) else { return }
            DispatchQueue.main.async { self?.consume(s) }
        }
        p.terminationHandler = { [weak self] pr in
            pipe.fileHandleForReading.readabilityHandler = nil
            try? FileManager.default.removeItem(at: cfg)
            DispatchQueue.main.async { self?.exited(status: pr.terminationStatus) }
        }
        do { try p.run(); proc = p } catch { state = .failed("Launch failed: \(error.localizedDescription)") }
    }

    private func consume(_ s: String) {
        log += s; if log.count > 8000 { log = String(log.suffix(8000)) }
        if s.contains("Tunnel is up and running") { state = .connected }
        else if s.contains("Could not authenticate") { state = .failed("Authentication failed — check password") }
    }

    private func exited(status: Int32) {
        proc = nil
        if case .failed = state { wantConnected = false; return }
        if !wantConnected { state = .disconnected; return }
        if case .connecting = state {
            state = .failed(log.contains("password is required") ? "sudo needs a password — use Set up admin access" : "Connection failed (exit \(status))")
        } else { state = .disconnected }
        if wantConnected, case .disconnected = state { /* unexpected drop */ state = .failed("Connection dropped") }
    }

    func disconnect() {
        wantConnected = false
        // sudo ignores signals from unprivileged senders, so signal openfortivpn via a narrow sudoers rule.
        if !VPN.sudoReady() {
            // Rule missing/outdated: ask for admin approval now, then disconnect.
            DispatchQueue.global().async { [weak self] in
                let err = VPN.installSudoers()
                DispatchQueue.main.async {
                    if let err { self?.state = .failed("Admin setup failed: \(err)") } else { self?.disconnect() }
                }
            }
            return
        }
        VPN.pkill("-INT")
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
            guard let self, !self.wantConnected, VPN.openfortivpnRunning() else { return }
            VPN.pkill("-TERM")
        }
        if proc == nil { state = .disconnected }
    }

    static func pkill(_ sig: String) {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.arguments = ["-n", "/usr/bin/pkill", sig, "-x", "openfortivpn"]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try? p.run()
    }
    static func openfortivpnRunning() -> Bool {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep"); p.arguments = ["-x", "openfortivpn"]
        p.standardOutput = FileHandle.nullDevice
        try? p.run(); p.waitUntilExit(); return p.terminationStatus == 0
    }

    /// Detect a tunnel started outside this app (e.g. from Terminal).
    func refreshExternal() {
        guard proc == nil else { return }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep"); p.arguments = ["-x", "openfortivpn"]
        p.standardOutput = FileHandle.nullDevice
        try? p.run(); p.waitUntilExit()
        let running = p.terminationStatus == 0
        switch (state, running) {
        case (.disconnected, true), (.failed, true): state = .external
        case (.external, false): state = .disconnected
        default: break
        }
    }

    func onWake() { if wantConnected && proc == nil { connect() } }

    /// One-time admin prompt to allow running ONLY openfortivpn without a password.
    static func installSudoers() -> String? {
        let tmp = NSTemporaryDirectory() + "fortivpn-sudoers-\(UUID().uuidString)"
        let rule = "\(NSUserName()) ALL=(root) NOPASSWD: \(binary), /usr/bin/pkill -INT -x openfortivpn, /usr/bin/pkill -TERM -x openfortivpn\n"
        try? rule.write(toFile: tmp, atomically: true, encoding: .utf8)
        let sh = "/usr/sbin/visudo -cf '\(tmp)' && /usr/bin/install -m 0440 -o root -g wheel '\(tmp)' \(sudoersPath)"
        var err: NSDictionary?
        NSAppleScript(source: "do shell script \"\(sh)\" with administrator privileges")?.executeAndReturnError(&err)
        try? FileManager.default.removeItem(atPath: tmp)
        if err == nil { UserDefaults.standard.set(ruleVersion, forKey: "sudoersVersion") }
        return err?[NSAppleScript.errorMessage] as? String
    }
    static func removeSudoers() {
        NSAppleScript(source: "do shell script \"/bin/rm -f \(sudoersPath)\" with administrator privileges")?.executeAndReturnError(nil)
    }
}

// MARK: - Settings window

final class SettingsWindow: NSWindowController {
    let host = NSTextField(), port = NSTextField(), user = NSTextField(), cert = NSTextField()
    let pass = NSSecureTextField()
    convenience init() {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 230), styleMask: [.titled, .closable], backing: .buffered, defer: false)
        w.title = "FortiVPN Settings"; w.center()
        self.init(window: w)
        let fields: [(String, NSTextField)] = [("Gateway host", host), ("Port", port), ("Username", user), ("Password", pass), ("Trusted cert (SHA-256)", cert)]
        let grid = NSGridView(views: fields.map { [NSTextField(labelWithString: $0.0), $0.1] })
        grid.rowSpacing = 10; grid.column(at: 0).xPlacement = .trailing
        fields.forEach { $0.1.widthAnchor.constraint(equalToConstant: 330).isActive = true }
        let save = NSButton(title: "Save", target: self, action: #selector(saveTapped)); save.keyEquivalent = "\r"
        let stack = NSStackView(views: [grid, save]); stack.orientation = .vertical; stack.alignment = .trailing; stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        w.contentView!.addSubview(stack)
        NSLayoutConstraint.activate([stack.centerXAnchor.constraint(equalTo: w.contentView!.centerXAnchor),
                                     stack.centerYAnchor.constraint(equalTo: w.contentView!.centerYAnchor)])
    }
    func show() {
        host.stringValue = Settings.host; port.stringValue = Settings.port; user.stringValue = Settings.username
        cert.stringValue = Settings.cert; pass.stringValue = ""; pass.placeholderString = Settings.password.isEmpty ? "" : "•••••••• (saved in Keychain)"
        NSApp.activate(ignoringOtherApps: true); showWindow(nil)
    }
    @objc func saveTapped() {
        Settings.host = host.stringValue.trimmingCharacters(in: .whitespaces); Settings.port = port.stringValue
        Settings.cert = cert.stringValue.trimmingCharacters(in: .whitespaces)
        let old = Settings.password
        Settings.username = user.stringValue
        let newPw = pass.stringValue.isEmpty ? old : pass.stringValue
        if !newPw.isEmpty { Keychain.set(Settings.username, newPw) }
        window?.close()
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    let vpn = VPN()
    let settings = SettingsWindow()
    var timer: Timer?
    var lastAlert = ""

    func applicationDidFinishLaunching(_ n: Notification) {
        vpn.onChange = { [weak self] in
            self?.render()
            if case .failed(let m) = self?.vpn.state ?? .disconnected, m != self?.lastAlert {
                self?.lastAlert = m
                let al = NSAlert(); al.messageText = "FortiVPN"; al.informativeText = m
                NSApp.activate(ignoringOtherApps: true); al.runModal()
            }
        }
        item.button?.target = self; item.button?.action = #selector(clicked)
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.vpn.refreshExternal() }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self?.vpn.onWake() }
        }
        vpn.refreshExternal(); render()
        if Settings.host.isEmpty { settings.show() }
        // First run: start at login by default. The app itself never auto-connects.
        if !UserDefaults.standard.bool(forKey: "loginItemInitialised") {
            UserDefaults.standard.set(true, forKey: "loginItemInitialised")
            try? SMAppService.mainApp.register()
        }
    }
    func applicationWillTerminate(_ n: Notification) { vpn.disconnect() }

    func render() {
        let (sym, tip): (String, String)
        switch vpn.state {
        case .disconnected: (sym, tip) = ("lock.open", "VPN: disconnected")
        case .connecting: (sym, tip) = ("arrow.triangle.2.circlepath", "VPN: connecting…")
        case .connected: (sym, tip) = ("lock.shield.fill", "VPN: connected")
        case .external: (sym, tip) = ("lock.shield.fill", "VPN: connected (started outside this app)")
        case .failed(let m): (sym, tip) = ("exclamationmark.triangle", "VPN error: \(m)")
        }
        item.button?.image = NSImage(systemSymbolName: sym, accessibilityDescription: tip)
        item.button?.toolTip = tip
    }

    /// Left click toggles; right click (or ctrl-click) opens the menu.
    @objc func clicked() {
        let e = NSApp.currentEvent
        if e?.type == .rightMouseUp || e?.modifierFlags.contains(.control) == true { showMenu(); return }
        switch vpn.state {
        case .connected, .connecting: vpn.disconnect()
        case .external: vpn.disconnect()
        default: vpn.connect()
        }
    }

    func showMenu() {
        let m = NSMenu()
        var title: String
        switch vpn.state {
        case .disconnected: title = "Disconnected"
        case .connecting: title = "Connecting…"
        case .connected: title = "Connected"
        case .external: title = "Connected (started outside this app)"
        case .failed(let s): title = "Error: \(s)"
        }
        m.addItem(withTitle: title, action: nil, keyEquivalent: "").isEnabled = false
        m.addItem(.separator())
        switch vpn.state {
        case .connected, .connecting: m.addItem(withTitle: "Disconnect", action: #selector(disconnect), keyEquivalent: "").target = self
        case .external: m.addItem(withTitle: "Disconnect", action: #selector(disconnect), keyEquivalent: "").target = self
        default: m.addItem(withTitle: "Connect", action: #selector(connect), keyEquivalent: "").target = self
        }
        m.addItem(.separator())
        m.addItem(withTitle: "Settings…", action: #selector(openSettings), keyEquivalent: ",").target = self
        if !VPN.sudoReady() { m.addItem(withTitle: FileManager.default.fileExists(atPath: VPN.sudoersPath) ? "Update admin access (one time)…" : "Set up admin access (one time)…", action: #selector(setupSudo), keyEquivalent: "").target = self }
        else { m.addItem(withTitle: "Remove admin access", action: #selector(removeSudo), keyEquivalent: "").target = self }
        m.addItem(withTitle: "Copy last log", action: #selector(copyLog), keyEquivalent: "").target = self
        let login = m.addItem(withTitle: "Launch at login", action: #selector(toggleLogin), keyEquivalent: "")
        login.target = self; login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        m.addItem(.separator())
        m.addItem(withTitle: "Quit", action: #selector(quit), keyEquivalent: "q").target = self
        item.menu = m; item.button?.performClick(nil); item.menu = nil
    }

    @objc func connect() { vpn.connect() }
    @objc func disconnect() { vpn.disconnect() }
    @objc func openSettings() { settings.show() }
    @objc func quit() { NSApp.terminate(nil) }
    @objc func copyLog() { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(vpn.lastLog, forType: .string) }
    @objc func setupSudo() {
        DispatchQueue.global().async {
            let err = VPN.installSudoers()
            DispatchQueue.main.async { if let err { let a = NSAlert(); a.messageText = "Admin setup failed"; a.informativeText = err; a.runModal() } }
        }
    }
    @objc func removeSudo() { DispatchQueue.global().async { VPN.removeSudoers() } }
    @objc func toggleLogin() {
        do { if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() } else { try SMAppService.mainApp.register() } }
        catch { let a = NSAlert(); a.messageText = "Launch at login failed"; a.informativeText = error.localizedDescription; a.runModal() }
    }
}

@main struct Main {
    static func main() {
        let app = NSApplication.shared
        let d = AppDelegate(); app.delegate = d
        app.setActivationPolicy(.accessory)
        app.run()
    }
}
