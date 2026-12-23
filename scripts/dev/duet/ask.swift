import Foundation
import CFNetwork
// How a program that heeds the system's settings reaches a site: what the system says, and what happens.
let url = URL(string: CommandLine.arguments[1])!
let settings = CFNetworkCopySystemProxySettings()!.takeRetainedValue()
let list = CFNetworkCopyProxiesForURL(url as CFURL, settings).takeRetainedValue() as NSArray
for case let p as NSDictionary in list {
    print("  system says:", p[kCFProxyTypeKey as String] ?? "?", p[kCFProxyHostNameKey as String] ?? "", p[kCFProxyPortNumberKey as String] ?? "", p[kCFProxyAutoConfigurationURLKey as String] ?? "")
}
let done = DispatchSemaphore(value: 0)
let cfg = URLSessionConfiguration.ephemeral
cfg.timeoutIntervalForRequest = 8
URLSession(configuration: cfg).dataTask(with: url) { d, r, e in
    let body = String(data: d ?? Data(), encoding: .utf8) ?? ""
    let ip = body.split(separator: "\n").filter { $0.hasPrefix("ip=") || $0.hasPrefix("loc=") }.joined(separator: " ")
    print("  it gets:", (r as? HTTPURLResponse)?.statusCode ?? 0, ip.isEmpty ? body.prefix(40) : ip[...], e.map { "error \(($0 as NSError).code) \($0.localizedDescription)" } ?? "")
    done.signal()
}.resume()
done.wait()
