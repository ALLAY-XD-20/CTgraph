import Foundation

/// Swift wrapper over `ctgraph_ffi.h` (`libctgraph_ffi.a` XCFramework).
/// Private keys remain encrypted in the iOS Keychain / Secure Enclave and are never uploaded.
public final class CtgraphBridge {
    public init() {}

    public func inspectContainer(path: String, trustedPublicJson: String?) -> String {
        return path.withCString { cPath in
            let ptr: UnsafeMutablePointer<CChar>? = trustedPublicJson.map { pubJson in
                pubJson.withCString { cPub in
                    ctgraph_inspect_json(cPath, cPub)
                }
            } ?? ctgraph_inspect_json(cPath, nil)

            guard let ptr else { return #"{"ok":false,"error":"null ffi response"}"# }
            defer { ctgraph_free_string(ptr) }
            return String(cString: ptr)
        }
    }
}
