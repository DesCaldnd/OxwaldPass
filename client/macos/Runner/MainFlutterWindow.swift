import Cocoa
import CoreServices
import UniformTypeIdentifiers
import FlutterMacOS

// Launch Services also indexes build trees, mounted disk images and deleted copies.
// Read Info.plist afresh so replacing an app while Pass is running updates its build.
struct InstalledBuffer {
  let url: URL
  let build: Int

  static func find(in directory: URL = URL(fileURLWithPath: "/Applications")) -> InstalledBuffer? {
    let url = directory.resolvingSymlinksInPath().appendingPathComponent("OxwaldBuffer.app", isDirectory: true)
    let executable = url.appendingPathComponent("Contents/MacOS/OxwaldBuffer")
    guard url.resolvingSymlinksInPath().path == url.path,
      executable.resolvingSymlinksInPath().path == executable.path,
      FileManager.default.isExecutableFile(atPath: executable.path),
      (try? executable.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
      let data = try? Data(contentsOf: url.appendingPathComponent("Contents/Info.plist")),
      let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
      info["CFBundleIdentifier"] as? String == "ru.oxwald.buffer",
      info["CFBundleExecutable"] as? String == "OxwaldBuffer",
      let version = info["CFBundleVersion"] as? String, let build = Int(version), build > 0
    else { return nil }
    return InstalledBuffer(url: url, build: build)
  }
}

class MainFlutterWindow: NSWindow {
  private var ssoBroker: BufferSsoBroker?
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    let registrar = flutterViewController.registrar(forPlugin: "OxwaldPassBufferSso")
    let broker = BufferSsoBroker(messenger: registrar.messenger)
    registrar.addApplicationDelegate(broker)
    ssoBroker = broker
    let updates = FlutterMethodChannel(
      name: "ru.oxwald.pass/updates",
      binaryMessenger: flutterViewController.engine.binaryMessenger
    )
    updates.setMethodCallHandler { [weak self] call, result in
      guard let self else { result(false); return }
      let args = call.arguments as? [String: String]
      switch call.method {
      case "openDiskImage":
        self.saveUpdate(path: args?["path"], buffer: false, result: result)
      case "openBufferDiskImage":
        self.saveUpdate(path: args?["path"], buffer: true, result: result)
      case "bufferBuildNumber":
        result(InstalledBuffer.find()?.build ?? 0)
      case "openBuffer":
        guard let app = InstalledBuffer.find() else { result(false); return }
        let completion: (NSRunningApplication?, Error?) -> Void = { running, error in
          DispatchQueue.main.async { result(running != nil && error == nil) }
        }
        let config = NSWorkspace.OpenConfiguration()
        if let raw = args?["uri"] {
          guard let uri = URL(string: raw), uri.scheme == "oxwald-buffer" else {
            result(false); return
          }
          NSWorkspace.shared.open([uri], withApplicationAt: app.url, configuration: config, completionHandler: completion)
        } else {
          NSWorkspace.shared.openApplication(at: app.url, configuration: config, completionHandler: completion)
        }
      default:
        result(FlutterMethodNotImplemented)
      }
    }

    super.awakeFromNib()
  }

  // Refuse the sandbox "created without user consent" quarantine state.
  // Never remove or rewrite flags to work around an installation denial.
  private static func hasDownloadConsent(_ url: URL) -> Bool {
    var bytes = [UInt8](repeating: 0, count: 4096)
    let size = bytes.withUnsafeMutableBytes { raw in
      getxattr(url.path, "com.apple.quarantine", raw.baseAddress, raw.count, 0, XATTR_NOFOLLOW)
    }
    guard size > 0,
      let field = String(decoding: bytes.prefix(size), as: UTF8.self).split(separator: ";").first,
      let flags = UInt32(field, radix: 16) else { return false }
    return flags & 0x04 == 0
  }

  // A disk image created in our sandbox cache is not an installable download.
  // Ask the user for a destination and write fresh bytes, never copy cache metadata.
  private func saveUpdate(path: String?, buffer: Bool, result: @escaping FlutterResult) {
    let asset = buffer ? "OxwaldBuffer-macos-arm64.dmg" : "OxwaldPass-macos.dmg"
    let repository = buffer ? "OxwaldBuffer" : "OxwaldPass"
    guard let path, let bundleIdentifier = Bundle.main.bundleIdentifier,
      let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
    else { result(false); return }
    let directory = caches.appendingPathComponent(bundleIdentifier)
      .appendingPathComponent("updates").resolvingSymlinksInPath()
    let source = URL(fileURLWithPath: path).resolvingSymlinksInPath()
    guard source.path.hasPrefix(directory.path + "/"), source.lastPathComponent == asset,
      (try? source.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
    else { result(false); return }

    let panel = NSSavePanel()
    panel.allowedContentTypes = [.diskImage]
    panel.nameFieldStringValue = asset
    panel.message = "Сохраните проверенный образ " + repository + " для установки."
    panel.beginSheetModal(for: self) { response in
      guard response == .OK, var destination = panel.url else {
        result(FlutterError(code: "save_cancelled", message: nil, details: nil))
        return
      }
      guard destination.pathExtension.lowercased() == "dmg",
        destination.resolvingSymlinksInPath() != source
      else { result(false); return }
      do {
        let data = try Data(contentsOf: source, options: .mappedIfSafe)
        // Do not replace a prior download or follow a pre-existing symbolic link.
        try data.write(to: destination, options: .withoutOverwriting)
        var metadata = URLResourceValues()
        metadata.quarantineProperties = [
          kLSQuarantineTypeKey as String: kLSQuarantineTypeWebDownload,
          kLSQuarantineAgentNameKey as String: "OxwaldPass",
          kLSQuarantineOriginURLKey as String: URL(
            string: "https://github.com/DesCaldnd/\(repository)/releases"
          )!,
        ]
        try destination.setResourceValues(metadata)
        destination.removeCachedResourceValue(forKey: .quarantinePropertiesKey)
        guard try destination.resourceValues(forKeys: [.quarantinePropertiesKey])
          .quarantineProperties?.isEmpty == false,
          Self.hasDownloadConsent(destination),
          try Data(contentsOf: destination, options: .mappedIfSafe) == data
        else { result(false); return }
        result(NSWorkspace.shared.open(destination))
      } catch {
        result(FlutterError(code: "save_failed", message: nil, details: nil))
      }
    }
  }
}

private class BufferSsoBroker: NSObject, FlutterAppLifecycleDelegate {
  private let channel: FlutterMethodChannel
  private var events: [[String: Any]] = []
  private var pending: [String: Date] = [:]
  private let lifetime: TimeInterval = 120

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: "ru.oxwald.pass/ingress", binaryMessenger: messenger)
    super.init()
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(false)
        return
      }
      switch call.method {
      case "takeEvents":
        let snapshot = self.events
        self.events.removeAll()
        result(snapshot)
      case "completeSso":
        self.complete(arguments: call.arguments, result: result)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  func handleOpen(_ urls: [URL]) -> Bool {
    var handled = false
    for url in urls where url.scheme == "oxwald-pass" {
      if url.host == "invite" || url.host == "register" {
        guard events.count < 16, url.absoluteString.utf8.count <= 4096 else { continue }
        events.append(["type": "link", "uri": url.absoluteString])
        channel.invokeMethod("eventsAvailable", arguments: nil)
        handled = true
        continue
      }
      guard url.host == "sso" else { continue }
      handled = true
      enqueue(url)
    }
    return handled
  }

  private func enqueue(_ url: URL) {
    pending = pending.filter { Date().timeIntervalSince($0.value) < lifetime }
    guard pending.count < 16, events.count < 16, url.absoluteString.utf8.count <= 4096,
      let request = URLComponents(url: url, resolvingAgainstBaseURL: false),
      request.path == "/start", request.fragment == nil, request.user == nil,
      request.password == nil, request.port == nil,
      let items = request.queryItems
    else {
      return
    }
    let names = Set(["client_id", "state", "code_challenge", "code_challenge_method", "scope", "nonce"])
    var fields: [String: String] = [:]
    for item in items {
      guard names.contains(item.name), fields[item.name] == nil, let value = item.value else {
        return
      }
      fields[item.name] = value
    }
    guard fields["client_id"] == "oxwald.buffer", fields["code_challenge_method"] == "S256",
      let state = fields["state"], isBase64URL(state, min: 22, max: 128), pending[state] == nil,
      let challenge = fields["code_challenge"], isBase64URL(challenge, min: 43, max: 43),
      let scope = fields["scope"]
    else {
      return
    }
    let scopes = scope.replacingOccurrences(of: "+", with: " ").split(separator: " ").map(String.init)
    guard scopes.count <= 64, scopes.count == Set(scopes).count,
      Set(["openid", "profile", "email"]).isSubset(of: Set(scopes)),
      scopes.allSatisfy({ $0.utf8.count <= 128 }),
      fields["nonce"].map({ isBase64URL($0, min: 22, max: 128) }) ?? true
    else {
      return
    }
    var event: [String: Any] = [
      "type": "macSso", "client_id": "oxwald.buffer", "state": state,
      "code_challenge": challenge, "code_challenge_method": "S256", "scopes": scopes,
    ]
    if let nonce = fields["nonce"] {
      event["nonce"] = nonce
    }
    pending[state] = Date()
    events.append(event)
    channel.invokeMethod("eventsAvailable", arguments: nil)
  }

  private func complete(arguments: Any?, result: @escaping FlutterResult) {
    guard let arguments = arguments as? [String: Any], let state = arguments["state"] as? String,
      let received = pending.removeValue(forKey: state), Date().timeIntervalSince(received) < lifetime,
      let buffer = InstalledBuffer.find()?.url
    else {
      result(false)
      return
    }
    var callback = URLComponents()
    callback.scheme = "oxwald-buffer"
    callback.host = "sso"
    callback.path = "/complete"
    var fields = [URLQueryItem(name: "state", value: state)]
    if let code = arguments["authorization_code"] as? String,
      isBase64URL(code, min: 22, max: 128)
    {
      fields.append(URLQueryItem(name: "code", value: code))
    } else {
      fields.append(URLQueryItem(name: "error", value: "access_denied"))
    }
    callback.queryItems = fields
    guard let url = callback.url else {
      result(false)
      return
    }
    NSWorkspace.shared.open([url], withApplicationAt: buffer, configuration: NSWorkspace.OpenConfiguration()) {
      _, error in
      DispatchQueue.main.async { result(error == nil) }
    }
  }

  private func isBase64URL(_ value: String, min: Int, max: Int) -> Bool {
    let count = value.utf8.count
    return (min...max).contains(count)
      && value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil
  }
}