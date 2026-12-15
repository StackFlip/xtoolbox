import AppKit
import Foundation
import WebKit

private let signInURL = URL(string: "https://developer.apple.com/download/all/")!
private let allowedDomains = ["apple.com", "icloud.com", "cdn-apple.com", "aaplimg.com", "mzstatic.com"]

private func isAllowedAppleURL(_ url: URL?) -> Bool {
    guard let url else { return false }
    if url.absoluteString == "about:blank" || url.absoluteString == "about:srcdoc" {
        return true
    }
    if url.scheme?.lowercased() == "blob",
       url.absoluteString.hasPrefix("blob:")
    {
        let inner = String(url.absoluteString.dropFirst("blob:".count))
        return isAllowedAppleURL(URL(string: inner))
    }
    guard url.scheme?.lowercased() == "https",
          url.user == nil,
          url.password == nil,
          let host = url.host?.lowercased(),
          !host.isEmpty
    else {
        return false
    }
    return allowedDomains.contains { domain in
        host == domain || host.hasSuffix("." + domain)
    }
}

private func isPostLoginDownloadURL(_ url: URL?) -> Bool {
    guard let url,
          url.scheme?.lowercased() == "https",
          let host = url.host?.lowercased(),
          host == "developer.apple.com"
    else {
        return false
    }
    return url.path.hasPrefix("/download")
}

private func emitJSONLineAndExit(_ payload: [String: Any], code: Int32) -> Never {
    if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
       var line = String(data: data, encoding: .utf8)
    {
        line.append("\n")
        FileHandle.standardOutput.write(Data(line.utf8))
    }
    Foundation.exit(code)
}

final class AppleAuthWindowController: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var pollTimer: Timer?
    private var finished = false
    private var probing = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()

        let frame = NSRect(x: 0, y: 0, width: 520, height: 680)
        webView = WKWebView(frame: frame, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self

        window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Sign in with Apple — xtoolbox"
        window.contentView = webView
        window.delegate = self
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.setActivationPolicy(.accessory)
        NSApp.activate(ignoringOtherApps: true)

        webView.load(URLRequest(url: signInURL))
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.75, repeats: true) { [weak self] _ in
            self?.probeSessionCookies()
        }
    }

    func windowWillClose(_ notification: Notification) {
        guard !finished else { return }
        finished = true
        pollTimer?.invalidate()
        emitJSONLineAndExit(["cancelled": true], code: 2)
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard isAllowedAppleURL(navigationAction.request.url) else {
            decisionHandler(.cancel)
            return
        }
        if navigationAction.targetFrame == nil, let url = navigationAction.request.url {
            decisionHandler(.cancel)
            webView.load(URLRequest(url: url))
            return
        }
        decisionHandler(.allow)
    }

    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = navigationAction.request.url, isAllowedAppleURL(url) {
            webView.load(URLRequest(url: url))
        }
        return nil
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        probeSessionCookies()
    }

    private func probeSessionCookies() {
        guard !finished, !probing, isPostLoginDownloadURL(webView.url) else { return }
        probing = true
        webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { [weak self] allCookies in
            guard let self else { return }
            self.probing = false
            guard !self.finished else { return }
            var captured: [String: String] = [:]
            for cookie in allCookies {
                if cookie.name == "myacinfo" || cookie.name == "itctx" || cookie.name == "ADCDownloadAuth" {
                    let trimmed = cookie.value.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty {
                        captured[cookie.name] = trimmed
                    }
                }
            }
            guard captured["ADCDownloadAuth"] != nil || captured["myacinfo"] != nil else { return }
            self.finished = true
            self.pollTimer?.invalidate()
            self.window.orderOut(nil)
            emitJSONLineAndExit(["cancelled": false, "cookies": captured], code: 0)
        }
    }
}

let app = NSApplication.shared
let controller = AppleAuthWindowController()
app.delegate = controller
app.run()
