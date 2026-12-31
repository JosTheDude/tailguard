// Usage statistics: which version is used, on which macOS, with which tools. Nothing that identifies a person or a Mac.
import Foundation

enum Telemetry {
    static let key = "usageStats"
    static var isOn: Bool { UserDefaults.standard.object(forKey: key) as? Bool ?? true }
    /// Set once the user has seen that statistics are sent. Nothing is before that.
    static let noticedKey = "usageStatsNoticed"
    static let address = (Bundle.main.infoDictionary?["TailguardStatsURL"] as? String).flatMap(URL.init).flatMap { $0.scheme == "https" && $0.host() != nil ? $0 : nil }

    /// Whether to tell people about statistics. A build without an address sends none.
    static var isOffered: Bool {
        #if SNAPSHOT
        true
        #else
        address != nil
        #endif
    }

    private struct Report: Encodable { let version: String, macOS: Int, tools: [String] }

    /// Exactly what is sent.
    static func example(tools: [String]) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let report = Report(version: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "dev",
                            macOS: ProcessInfo.processInfo.operatingSystemVersion.majorVersion, tools: tools.sorted())
        return (try? encoder.encode(report)).map { String(decoding: $0, as: UTF8.self) } ?? ""
    }

    /// At most once per UTC day, so the counts are Macs per day without an ID to count them by.
    static func send(tools: [String]) {
        #if !SNAPSHOT
        let defaults = UserDefaults.standard, today = Int(Date.now.timeIntervalSince1970 / 86400)
        guard isOn, defaults.bool(forKey: noticedKey), let address, Bundle.main.infoDictionary?["CFBundleShortVersionString"] != nil,
              defaults.integer(forKey: "usageStatsDay") != today else { return }
        defaults.set(today, forKey: "usageStatsDay") // before the answer: a lost report is better than a second one
        var request = URLRequest(url: address, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.httpBody = Data(example(tools: tools).utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Tailguard", forHTTPHeaderField: "User-Agent")
        request.setValue("en", forHTTPHeaderField: "Accept-Language") // the default would tell the Mac's languages
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        URLSession(configuration: config).dataTask(with: request).resume()
        #endif
    }
}
