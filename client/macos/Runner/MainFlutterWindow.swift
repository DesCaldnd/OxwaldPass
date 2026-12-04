import Cocoa
import CoreServices
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    let updates = FlutterMethodChannel(
      name: "ru.oxwald.pass/updates",
      binaryMessenger: flutterViewController.engine.binaryMessenger
    )
    updates.setMethodCallHandler { call, result in
      guard call.method == "openDiskImage" else {
        result(FlutterMethodNotImplemented)
        return
      }
      let args = call.arguments as? [String: String]
      result(Self.openUpdateDiskImage(path: args?["path"]))
    }

    super.awakeFromNib()
  }

  private static func openUpdateDiskImage(path: String?) -> Bool {
    guard let path, let bundleIdentifier = Bundle.main.bundleIdentifier,
      let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
    else {
      return false
    }
    // path_provider uses a bundle-specific subdirectory on macOS.
    let directory = caches.appendingPathComponent(bundleIdentifier)
      .appendingPathComponent("updates").resolvingSymlinksInPath()
    var image = URL(fileURLWithPath: path).resolvingSymlinksInPath()
    guard image.path.hasPrefix(directory.path + "/"),
      image.lastPathComponent == "OxwaldPass-macos.dmg"
    else {
      return false
    }

    do {
      let resources = try image.resourceValues(forKeys: [.isRegularFileKey, .quarantinePropertiesKey])
      guard resources.isRegularFile == true else {
        return false
      }
      if resources.quarantineProperties?.isEmpty != false {
        var quarantine = URLResourceValues()
        quarantine.quarantineProperties = [
          kLSQuarantineTypeKey as String: kLSQuarantineTypeWebDownload,
          kLSQuarantineAgentNameKey as String: "OxwaldPass",
          kLSQuarantineOriginURLKey as String: URL(
            string: "https://github.com/DesCaldnd/OxwaldPass/releases"
          )!,
        ]
        try image.setResourceValues(quarantine)
        image.removeCachedResourceValue(forKey: .quarantinePropertiesKey)
        guard try image.resourceValues(forKeys: [.quarantinePropertiesKey])
          .quarantineProperties?.isEmpty == false
        else {
          return false
        }
      }
    } catch {
      return false
    }

    return NSWorkspace.shared.open(image)
  }
}
