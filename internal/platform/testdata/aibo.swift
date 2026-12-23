// Stands in for Claude Duet: it asks a site over and over the way Duet does, by URLSession and so by
// macOS's own settings, and tells of each answer whether it came through a proxy.
import Foundation

final class Teller: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        for t in metrics.transactionMetrics where t.response != nil {
            say(t.isProxyConnection ? "proxy" : "direct", t.isReusedConnection ? "reused" : "new", t.remoteAddress ?? "-", t.remotePort ?? 0)
        }
    }
}

func say(_ words: Any...) {
    print(String(format: "%.3f", Date().timeIntervalSince1970), words.map { "\($0)" }.joined(separator: " "))
    fflush(stdout)
}

let config = URLSessionConfiguration.default
config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
config.timeoutIntervalForRequest = 5
let session = URLSession(configuration: config, delegate: Teller(), delegateQueue: nil)
while true {
    session.dataTask(with: URL(string: CommandLine.arguments[1])!) { _, _, error in
        if let error { say("error", (error as NSError).code) }
    }.resume()
    Thread.sleep(forTimeInterval: 0.5)
}
