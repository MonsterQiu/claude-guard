// Goes online in the ways an app of macOS can, and says whether that was through a proxy.
import Foundation
import Network

setvbuf(stdout, nil, _IOLBF, 0)
let args = CommandLine.arguments
let start = Date()
func at() -> String { String(format: "%5.1f", Date().timeIntervalSince(start)) }

final class Watcher: NSObject, URLSessionWebSocketDelegate {
    let tag: String; let done = DispatchSemaphore(value: 0); var proxy = "?", remote = ""
    init(_ tag: String) { self.tag = tag }
    func urlSession(_ s: URLSession, webSocketTask t: URLSessionWebSocketTask, didOpenWithProtocol p: String?) { print("  \(at()) \(tag) is open"); t.cancel(with: .goingAway, reason: nil) }
    func urlSession(_ s: URLSession, task: URLSessionTask, didFinishCollecting m: URLSessionTaskMetrics) {
        for t in m.transactionMetrics { proxy = t.isProxyConnection ? "PROXY" : "DIRECT"; remote = "\(t.remoteAddress ?? "-"):\(t.remotePort ?? 0)" }
    }
    func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) {
        print("  \(at()) \(tag) \(proxy) \(remote) status \((task.response as? HTTPURLResponse)?.statusCode ?? 0) \(e.map { "error \(($0 as NSError).code)" } ?? "ok")"); done.signal()
    }
}
func session(_ w: Watcher) -> URLSession {
    let c = URLSessionConfiguration.ephemeral; c.timeoutIntervalForRequest = 6
    return URLSession(configuration: c, delegate: w, delegateQueue: nil)
}
func data(_ url: String) { let w = Watcher("data"), s = session(w); s.dataTask(with: URL(string: url)!).resume(); w.done.wait(); s.invalidateAndCancel() }
func socket(_ url: String) {
    let w = Watcher("websocket"), s = session(w), t = s.webSocketTask(with: URL(string: url)!)
    t.resume(); t.receive { _ in }
    if w.done.wait(timeout: .now() + 9) == .timedOut { print("  \(at()) websocket: nothing after 9 s") }
    s.invalidateAndCancel()
}
func raw(_ host: String) {
    let c = NWConnection(host: .init(host), port: 443, using: .tls), done = DispatchSemaphore(value: 0)
    c.stateUpdateHandler = { st in
        switch st {
        case .ready: c.requestEstablishmentReport(queue: .global()) { r in print("  \(at()) connection ready, proxy configured \(r?.proxyConfigured ?? false), used \(r?.usedProxy ?? false)"); done.signal() }
        case .failed(let e): print("  \(at()) connection failed \(e)"); done.signal()
        case .waiting(let e): print("  \(at()) connection waits \(e)")
        default: break
        }
    }
    c.start(queue: .global()); if done.wait(timeout: .now() + 8) == .timedOut { print("  connection: nothing after 8 s") }; c.cancel()
}
switch args[1] {
case "data": data(args[2])
case "ws": socket(args[2])
case "raw": raw(args[2])
case "loop": while Date().timeIntervalSince(start) < Double(args[3])! { data(args[2]); usleep(500_000) }
default: break
}
