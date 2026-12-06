import CryptoKit
import Foundation
import Security

/// Signing on a SayoSign server (server/sayosign_server.py). The server gets the certificate,
/// profile and options for one job; it fetches the IPA from its source URL itself when it can,
/// otherwise this iPhone uploads it in parts. Tweaks and the hook framework are uploaded once
/// and reused by checksum. The signed IPA is installed straight from the server; a copy comes to
/// the iPhone only when needed (pairing, running inside SayoSign) or when Settings ask for it.
enum RemoteSigner {
    /// Cloudflare refuses requests over 100 MB, so files go up in parts of this size.
    static let chunk = 16 * 1024 * 1024

    /// IPA uploads in progress by library app, so signing joins the one started at import.
    @MainActor final class IPAUpload {
        var fraction = 0.0
        var listeners: [@MainActor (Double) -> Void] = []
        var task: Task<String, Error>?
        func report(_ f: Double) {
            fraction = f
            listeners.forEach { $0(f) }
        }
    }
    @MainActor static var ipaUploads: [UUID: IPAUpload] = [:]
    /// Uploads of a fresh import that finished before the app reached the library.
    @MainActor static var earlySHA: [UUID: String] = [:]

    /// Keeps SayoSign running in the background while anything talks to the server.
    @MainActor private static var holds = 0
    @MainActor static func hold() {
        holds += 1
        if holds == 1 { InstallServer.shared.keepAlive(true) }
    }
    @MainActor static func release() {
        holds = max(0, holds - 1)
        if holds == 0 { InstallServer.shared.keepAlive(false) }
    }

    struct Info {
        var version: String
        var queue: Int
        var freeDisk: Int64
        var ttl: Int
    }

    // MARK: Server key (Keychain)

    private static let keyAccount = "remote-signing-key"

    static var key: String {
        get {
            let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "dev.murk.sayosign",
                                    kSecAttrAccount as String: keyAccount, kSecReturnData as String: true]
            var out: CFTypeRef?
            guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return "" }
            return String(data: d, encoding: .utf8) ?? ""
        }
        set {
            let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "dev.murk.sayosign",
                                       kSecAttrAccount as String: keyAccount]
            SecItemDelete(base as CFDictionary)
            let v = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !v.isEmpty else { return }
            var add = base
            add[kSecValueData as String] = Data(v.utf8)
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            SecItemAdd(add as CFDictionary, nil)
        }
    }

    static func isConfigured(_ settings: AppSettings) -> Bool {
        !settings.remoteServer.trimmingCharacters(in: .whitespaces).isEmpty && !key.isEmpty
    }

    // MARK: HTTP

    static func base(_ settings: AppSettings) throws -> String {
        var b = settings.remoteServer.trimmingCharacters(in: .whitespacesAndNewlines)
        if b.isEmpty { throw SayoError(L("Set up the signing server in Settings")) }
        if !b.lowercased().hasPrefix("http") { b = "https://" + b }
        while b.hasSuffix("/") { b.removeLast() }
        return b + "/api"
    }

    struct Response {
        var status: Int
        var json: [String: Any]
        var http: HTTPURLResponse
    }

    /// Sends each task's upload progress to its own handler; one session for all requests,
    /// so connections (TLS, HTTP/2 to Cloudflare) are reused between parts.
    final class Transport: NSObject, URLSessionTaskDelegate {
        private var handlers: [Int: (Int64) -> Void] = [:]
        private let lock = NSLock()
        lazy var session: URLSession = {
            let c = URLSessionConfiguration.default
            // Idle timeout per request: a part that stalls this long is retried from where the
            // server says it stopped. The whole transfer has no short limit.
            c.timeoutIntervalForRequest = 120
            c.timeoutIntervalForResource = 6 * 3600
            c.waitsForConnectivity = false
            c.requestCachePolicy = .reloadIgnoringLocalCacheData
            c.urlCache = nil
            c.httpMaximumConnectionsPerHost = 4
            return URLSession(configuration: c, delegate: self, delegateQueue: nil)
        }()
        func set(_ id: Int, _ h: ((Int64) -> Void)?) {
            lock.lock(); handlers[id] = h; lock.unlock()
        }
        func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                        totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
            lock.lock(); let h = handlers[task.taskIdentifier]; lock.unlock()
            h?(totalBytesSent)
        }
    }
    static let transport = Transport()

    /// Errors worth another try: the network, timeouts, Cloudflare/nginx hiccups.
    static func isTransient(_ e: Error) -> Bool {
        guard let u = e as? URLError else { return false }
        switch u.code {
        case .cancelled, .userAuthenticationRequired, .badURL, .unsupportedURL: return false
        default: return true
        }
    }

    /// Exponential backoff with jitter: about 1, 2, 4, 8, 16 s, then 20 s.
    static func backoff(_ attempt: Int) async throws {
        let base = min(20.0, pow(2.0, Double(max(0, attempt - 1))))
        let s = base * Double.random(in: 0.75...1.25)
        try await Task.sleep(nanoseconds: UInt64(s * 1_000_000_000))
    }

    static func request(_ method: String, _ path: String, settings: AppSettings, json: Any? = nil, body: Data? = nil,
                        timeout: TimeInterval? = nil, sent: ((Int64) -> Void)? = nil) async throws -> Response {
        let root = try base(settings)
        guard let url = URL(string: root + path) else { throw SayoError(L("Invalid URL")) }
        var r = URLRequest(url: url)
        r.httpMethod = method
        r.timeoutInterval = timeout ?? (body != nil ? 120 : 30)
        r.setValue("Bearer " + key, forHTTPHeaderField: "Authorization")
        r.setValue("SayoSign/1.0", forHTTPHeaderField: "User-Agent")
        var payload: Data?
        if let j = json {
            payload = try JSONSerialization.data(withJSONObject: j)
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        } else if let b = body {
            payload = b
            r.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        }
        // Reads are safe to repeat, so a lost answer is simply asked again.
        let idempotent = method == "GET" || method == "HEAD"
        var attempt = 0
        while true {
            attempt += 1
            do {
                let (data, resp) = try await send(r, payload: payload, sent: sent)
                guard let http = resp as? HTTPURLResponse else { throw SayoError(L("The signing server did not answer")) }
                // Cloudflare 52x / nginx 502-504 while the service restarts: try again.
                if idempotent, [502, 503, 504, 520, 521, 522, 523, 524].contains(http.statusCode), attempt < 5 {
                    try await backoff(attempt)
                    continue
                }
                let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
                if http.statusCode == 401 { throw SayoError(L("The signing server refused the key. Check it in Settings → Signing server.")) }
                if http.statusCode == 403 || (http.statusCode >= 500 && obj.isEmpty) {
                    throw SayoError(LF("The signing server is unavailable (HTTP %ld)", http.statusCode))
                }
                return Response(status: http.statusCode, json: obj, http: http)
            } catch {
                if idempotent, isTransient(error), attempt < 5 {
                    try await backoff(attempt)
                    continue
                }
                throw error
            }
        }
    }

    private static func send(_ r: URLRequest, payload: Data?, sent: ((Int64) -> Void)?) async throws -> (Data, URLResponse) {
        let s = transport.session
        guard let p = payload else { return try await s.data(for: r) }
        // A plain upload task so its id is known for progress before it starts.
        return try await withCheckedThrowingContinuation { (c: CheckedContinuation<(Data, URLResponse), Error>) in
            var task: URLSessionUploadTask!
            task = s.uploadTask(with: r, from: p) { data, resp, err in
                transport.set(task.taskIdentifier, nil)
                if let e = err { c.resume(throwing: e); return }
                guard let resp else { c.resume(throwing: URLError(.badServerResponse)); return }
                c.resume(returning: (data ?? Data(), resp))
            }
            transport.set(task.taskIdentifier, sent)
            task.resume()
        }
    }

    static func ping(_ settings: AppSettings) async throws -> Info {
        let r = try await request("GET", "/ping", settings: settings)
        guard r.status == 200, r.json["server"] as? String == "sayosign" else {
            throw SayoError(LF("The signing server is unavailable (HTTP %ld)", r.status))
        }
        return Info(version: r.json["version"] as? String ?? "?", queue: r.json["queue"] as? Int ?? 0,
                    freeDisk: (r.json["free_disk"] as? NSNumber)?.int64Value ?? 0, ttl: r.json["ttl"] as? Int ?? 0)
    }

    // MARK: Files

    static func sha256(_ file: URL) throws -> String {
        let h = try FileHandle(forReadingFrom: file)
        defer { try? h.close() }
        var hasher = SHA256()
        while true {
            let d = try h.read(upToCount: 4 * 1024 * 1024) ?? Data()
            if d.isEmpty { break }
            hasher.update(data: d)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static func fileSize(_ u: URL) -> Int64 {
        (try? FileManager.default.attributesOfItem(atPath: u.path)[.size] as? NSNumber)?.int64Value ?? 0
    }

    /// Uploads a file unless the server has it already, resuming a part-done upload.
    /// Parts adapt to the network: they aim at ~12 s each (1–48 MB), so a slow or VPN uplink never
    /// sends a part long enough to time out, and a fast one is not slowed by many small requests.
    /// A failed part is retried with exponential backoff from the offset the server reports;
    /// only 8 failures in a row without any progress give up.
    static func upload(_ file: URL, sha known: String? = nil, settings: AppSettings,
                       progress: ((Double) -> Void)? = nil) async throws -> String {
        let sha = try known ?? sha256(file)
        let total = fileSize(file)
        let head = try await request("HEAD", "/blobs/\(sha)", settings: settings)
        if head.status == 200 { progress?(1); return sha }
        var offset = Int64(head.http.value(forHTTPHeaderField: "X-Upload-Offset") ?? "0") ?? 0
        if offset > total { offset = 0 }
        let h = try FileHandle(forReadingFrom: file)
        defer { try? h.close() }
        let mb = 1024 * 1024
        var partSize = 4 * mb
        var failures = 0
        while offset < total || total == 0 {
            try Task.checkCancellation()
            try h.seek(toOffset: UInt64(offset))
            let part = try h.read(upToCount: partSize) ?? Data()
            let start = offset
            let began = Date()
            var err: Error?
            do {
                let r = try await request("PUT", "/blobs/\(sha)?offset=\(offset)&total=\(total)", settings: settings, body: part,
                                          timeout: 120) { sent in
                    if total > 0 { progress?(Double(start + sent) / Double(total)) }
                }
                if r.json["complete"] as? Bool == true { break }
                if let o = (r.json["offset"] as? NSNumber)?.int64Value {
                    // 409 (wrong offset) also lands here: carry on where the server is.
                    if o > offset { failures = 0 }
                    offset = o
                    if r.status == 200 {
                        let secs = max(0.3, Date().timeIntervalSince(began))
                        let speed = Double(part.count) / secs
                        let next = Int(speed * 12) / mb * mb
                        partSize = min(48 * mb, max(mb, min(next, partSize * 2)))
                    }
                } else if r.status >= 500 || r.status == 408 || r.status == 429 {
                    err = SayoError(r.json["error"] as? String ?? "HTTP \(r.status)")
                } else {
                    throw SayoError(r.json["error"] as? String ?? "HTTP \(r.status)")
                }
            } catch {
                guard isTransient(error) else { throw error }
                err = error
                partSize = max(mb, partSize / 2)
            }
            if let e = err {
                failures += 1
                if failures >= 8 { throw e }
                try await backoff(failures)
                let again = try await request("HEAD", "/blobs/\(sha)", settings: settings)
                if again.status == 200 { break }
                let o = Int64(again.http.value(forHTTPHeaderField: "X-Upload-Offset") ?? "0") ?? 0
                if o > offset { failures = 0 }
                offset = min(o, total)
            }
            if total == 0 { break }
        }
        progress?(1)
        return sha
    }

    /// A folder (a .framework) as a zip holding that folder, for upload.
    static func zipFolder(_ dir: URL) throws -> URL {
        let fm = FileManager.default
        let root = Paths.work.appendingPathComponent("zip-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        try fm.copyItem(at: dir, to: root.appendingPathComponent(dir.lastPathComponent))
        let out = Paths.work.appendingPathComponent(UUID().uuidString + ".zip")
        try SayoCore.zip(root, to: out, level: 6)
        return out
    }

    static var hookFramework: URL? {
        guard let fw = Bundle.main.privateFrameworksURL?.appendingPathComponent("CydiaSubstrate.framework"),
              FileManager.default.fileExists(atPath: fw.path) else { return nil }
        return fw
    }

    // MARK: Signing

    static func optionsJSON(_ o: SayoCore.SignOptions) -> [String: Any] {
        ["bundle_id": o.bundleID, "name": o.displayName, "version": o.version, "short_version": o.shortVersion,
         "min_ios": o.minIOS, "remove_plugins": o.removePlugins, "remove_watch": o.removeWatch,
         "remove_url_schemes": o.removeURLSchemes, "file_sharing": o.fileSharing, "container": o.container,
         "compression": Int(o.compression)]
    }

    @MainActor static func identityJSON(_ ident: Identity, cert c: StoredCertificate, state: AppState) throws -> [String: Any] {
        var err: Unmanaged<CFError>?
        if let raw = SecKeyCopyExternalRepresentation(ident.key, &err) as Data? {
            return ["key": raw.base64EncodedString(), "cert": ident.certificate.base64EncodedString()]
        }
        if !c.fromAppleID, let files = state.certificateFiles(c) {
            return ["p12": files.p12.base64EncodedString(), "password": files.password]
        }
        throw SayoError(L("This certificate's private key cannot leave the iPhone, sign it here instead"))
    }

    static func stageName(_ s: String) -> String {
        switch s {
        case "upload": return L("Uploading to the server")
        case "queued": return L("Waiting in the server queue")
        case "fetch": return L("Server is downloading the IPA")
        case "unzip": return L("Server is unpacking")
        case "prepare": return L("Patching Info.plist")
        case "inject": return L("Injecting tweaks")
        case "sign": return L("Signing on the server")
        case "zip": return L("Packing IPA")
        case "download": return L("Downloading the signed IPA")
        default: return s
        }
    }
}

extension AppState {
    /// Same inputs as performSign, done by the signing server.
    func performRemoteSign(app: LibraryApp, cert c: StoredCertificate, options: SayoCore.SignOptions, tweaks: [URL],
                           progress: @escaping @MainActor (Double, String) -> Void) async throws -> SignedApp {
        let settings = self.settings
        var opts = options
        opts.compression = Int32(settings.compressionLevel)
        let appName = opts.displayName.isEmpty ? app.name : opts.displayName
        let (ident, profile, prepared) = try await signingMaterial(app: app, cert: c, options: opts, appName: appName, progress: progress)
        opts = prepared
        let identity = try RemoteSigner.identityJSON(ident, cert: c, state: self)

        RemoteSigner.hold()
        defer { RemoteSigner.release() }
        var temp: [URL] = []
        defer { temp.forEach { try? Paths.fm.removeItem(at: $0) } }

        // Tweaks: small, uploaded once and then found by checksum.
        progress(0.02, "upload")
        func uploadTweak(_ t: URL) async throws -> String {
            var isDir: ObjCBool = false
            Paths.fm.fileExists(atPath: t.path, isDirectory: &isDir)
            var file = t
            if isDir.boolValue {
                file = try await Task.detached { try RemoteSigner.zipFolder(t) }.value
                temp.append(file)
            }
            return try await RemoteSigner.upload(file, settings: settings)
        }
        func uploadHook() async throws -> String? {
            guard let fw = RemoteSigner.hookFramework else { return nil }
            let z = try await Task.detached { try RemoteSigner.zipFolder(fw) }.value
            temp.append(z)
            return try await RemoteSigner.upload(z, settings: settings)
        }
        var tweakRefs: [[String: Any]] = []
        for t in tweaks {
            let sha = try await uploadTweak(t)
            tweakRefs.append(["name": t.lastPathComponent, "sha": sha])
        }
        var spec: [String: Any] = ["identity": identity, "profile": profile.base64EncodedString(),
                                   "options": RemoteSigner.optionsJSON(opts), "tweaks": tweakRefs,
                                   "remove_embedded": opts.removeEmbedded, "title": appName]
        if !tweaks.isEmpty, let sha = try await uploadHook() {
            spec["hook"] = ["sha": sha]
        }
        if let icon = opts.iconPNG, let d = try? Data(contentsOf: icon) { spec["icon"] = d.base64EncodedString() }
        if let e = opts.entitlements, let d = try? Data(contentsOf: e) { spec["entitlements"] = d.base64EncodedString() }

        // The IPA: from its source URL when there is one, else packed from the library and uploaded.
        var serverStart = 0.05
        func uploadIPA() async throws -> String {
            progress(0.03, "upload")
            let sha = try await uploadLibraryIPA(app) { f in progress(0.05 + 0.4 * f, "upload") }
            serverStart = 0.45
            return sha
        }
        if let origin = app.originURL, origin.lowercased().hasPrefix("http") {
            spec["ipa"] = ["url": origin]
        } else {
            let sha = try await uploadIPA()
            spec["ipa"] = ["sha": sha]
        }

        var job: [String: Any] = [:]
        var attempts = 0
        while true {
            attempts += 1
            var r = try await RemoteSigner.request("POST", "/jobs", settings: settings, json: spec)
            if r.status == 409, let need = r.json["need"] as? [String] {
                // The server dropped an upload from its cache meanwhile.
                if let ipa = spec["ipa"] as? [String: String], let sha = ipa["sha"], need.contains(sha) {
                    let again = try await uploadIPA()
                    spec["ipa"] = ["sha": again]
                }
                for (i, t) in tweaks.enumerated() where need.contains(tweakRefs[i]["sha"] as? String ?? "") {
                    _ = try await uploadTweak(t)
                }
                if let h = spec["hook"] as? [String: String], need.contains(h["sha"] ?? ""), let sha = try await uploadHook() {
                    spec["hook"] = ["sha": sha]
                }
                r = try await RemoteSigner.request("POST", "/jobs", settings: settings, json: spec)
            }
            guard r.status == 202, let id = r.json["id"] as? String else {
                throw SayoError(r.json["error"] as? String ?? LF("The signing server is unavailable (HTTP %ld)", r.status))
            }
            job = try await waitForJob(id, settings: settings, serverStart: serverStart, progress: progress)
            if job["state"] as? String == "done" { break }
            let code = job["error_code"] as? String ?? ""
            // The server could not fetch the source URL (login, expired link...): upload it instead.
            if code == "fetch", attempts == 1, (spec["ipa"] as? [String: String])?["url"] != nil {
                let sha = try await uploadIPA()
                spec["ipa"] = ["sha": sha]
                continue
            }
            throw SayoError(L("Server") + ": " + (job["error"] as? String ?? L("Signing failed")))
        }

        guard let result = job["result"] as? [String: Any], let ipa = result["ipa_url"] as? String else {
            throw SayoError(L("Signing failed"))
        }
        let finalName = result["name"] as? String ?? appName
        let finalVersion = result["version"] as? String ?? ""
        let safe = finalName.replacingOccurrences(of: "/", with: "-")
        let fileName = "\(safe)_\(finalVersion)_\(UUID().uuidString.prefix(6)).ipa"
        let expires = (result["expires"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue) }
        var signedApp = SignedApp(id: UUID(), libraryID: app.id, name: finalName, bundleID: result["bundle_id"] as? String ?? "",
                                  version: finalVersion, certificateName: c.nickname, signedAt: Date(), ipaFile: fileName,
                                  size: (result["size"] as? NSNumber)?.int64Value ?? 0, tweaks: tweaks.map { $0.lastPathComponent },
                                  viaAppleID: c.fromAppleID, container: opts.container ? true : nil,
                                  remoteManifest: result["manifest_url"] as? String, remoteExpires: expires, remoteIPA: ipa)
        // Installed straight from the server, so nothing has to come back to the iPhone first.
        // Running inside SayoSign needs the file here.
        if opts.container {
            progress(0.9, "download")
            _ = try await ensureLocalCopy(signedApp) { f in progress(0.9 + 0.1 * f, "download") }
            signedApp.size = RemoteSigner.fileSize(ipaURL(signedApp))
        }
        signed.insert(signedApp, at: 0)
        save()
        if signedApp.viaAppleID == true { AppState.remindBeforeExpiry(signedApp) }
        if settings.remoteKeepCopy && !opts.container {
            let copy = signedApp
            Task { _ = try? await self.ensureLocalCopy(copy) }
        }
        return signedApp
    }

    /// The signed IPA on this iPhone, downloaded from the server if there is no copy yet.
    func ensureLocalCopy(_ s: SignedApp, progress: (@MainActor (Double) -> Void)? = nil) async throws -> URL {
        let local = ipaURL(s)
        if Paths.fm.fileExists(atPath: local.path) { return local }
        guard s.onServer, let r = s.remoteIPA, let u = URL(string: r) else {
            throw SayoError(L("The server no longer has this app. Sign it again."))
        }
        let file = try await Downloader.download(u, tag: "signed|\(s.ipaFile)") { f in
            Task { @MainActor in progress?(f) }
        }
        if !Paths.fm.fileExists(atPath: local.path) { try Paths.fm.moveItem(at: file, to: local) }
        return local
    }

    /// Uploads a library app once: a later call finds it on the server by checksum, and a call
    /// while an upload is running (started at import) joins that upload. `original` is the IPA
    /// file the app was imported from: it goes up as it is, while the import is still unpacking,
    /// with no repacking. Without it the library folder is packed with fast deflate first.
    func uploadLibraryIPA(_ app: LibraryApp, original: URL? = nil,
                          progress: @escaping @MainActor (Double) -> Void) async throws -> String {
        let settings = self.settings
        if original == nil, let known = library.first(where: { $0.id == app.id })?.remoteSHA,
           let head = try? await RemoteSigner.request("HEAD", "/blobs/\(known)", settings: settings), head.status == 200 {
            progress(1)
            return known
        }
        let up: RemoteSigner.IPAUpload
        if let running = RemoteSigner.ipaUploads[app.id] {
            up = running
        } else {
            up = RemoteSigner.IPAUpload()
            RemoteSigner.ipaUploads[app.id] = up
            let id = app.id
            up.task = Task { @MainActor in
                RemoteSigner.hold()
                defer {
                    RemoteSigner.release()
                    RemoteSigner.ipaUploads[id] = nil
                }
                // The imported IPA itself, also when an upload of it broke off earlier: the server
                // kept the part already sent, so this goes on from there.
                let kept = Paths.work.appendingPathComponent("up-" + id.uuidString + ".ipa")
                let file: URL
                if let o = original {
                    file = o
                } else if Paths.fm.fileExists(atPath: kept.path) {
                    file = kept
                } else {
                    let dir = Paths.library.appendingPathComponent(id.uuidString, isDirectory: true)
                    file = Paths.work.appendingPathComponent(UUID().uuidString + ".ipa")
                    // Fast deflate: about half the bytes of a stored zip for little CPU.
                    try await Task.detached { try SayoCore.zip(dir, to: file, level: 1) }.value
                }
                let isKept = file.lastPathComponent == kept.lastPathComponent
                let sha = try await Task.detached { try RemoteSigner.sha256(file) }.value
                let done: String
                do {
                    done = try await RemoteSigner.upload(file, sha: sha, settings: settings) { f in
                        Task { @MainActor in up.report(f) }
                    }
                } catch {
                    if !isKept { try? Paths.fm.removeItem(at: file) }
                    throw error
                }
                try? Paths.fm.removeItem(at: file)
                self.rememberRemoteSHA(done, for: id)
                return done
            }
        }
        up.listeners.append(progress)
        progress(up.fraction)
        guard let task = up.task else { throw SayoError(L("Signing failed")) }
        return try await task.value
    }

    /// The checksum may come before the import has put the app in the library.
    func rememberRemoteSHA(_ sha: String, for id: UUID) {
        if let i = library.firstIndex(where: { $0.id == id }) {
            library[i].remoteSHA = sha
            save()
        } else {
            RemoteSigner.earlySHA[id] = sha
        }
    }

    private func waitForJob(_ id: String, settings: AppSettings, serverStart: Double,
                            progress: @escaping @MainActor (Double, String) -> Void) async throws -> [String: Any] {
        var failures = 0
        while true {
            try await Task.sleep(nanoseconds: 800_000_000)
            let r: RemoteSigner.Response
            do {
                r = try await RemoteSigner.request("GET", "/jobs/\(id)", settings: settings)
                failures = 0
            } catch let e as URLError {
                failures += 1
                if failures > 15 { throw e }
                continue
            }
            guard r.status == 200 else { throw SayoError(r.json["error"] as? String ?? "HTTP \(r.status)") }
            let state = r.json["state"] as? String ?? ""
            let f = (r.json["progress"] as? NSNumber)?.doubleValue ?? 0
            let stage = state == "queued" ? "queued" : (r.json["stage"] as? String ?? "")
            progress(serverStart + (0.9 - serverStart) * f, stage)
            if state == "done" || state == "error" || state == "expired" || state == "deleted" { return r.json }
        }
    }
}
