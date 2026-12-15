# TIME-SWAP Mobile Architecture (Android & iOS)

## Shared Security Model
Both Android and iOS clients bind directly to `crates/ctgraph-ffi` (`libctgraph_ffi`) compiled for mobile ABIs:
- **Android**: `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android` loaded via JNI (`CtgraphNativeBridge.kt`). Private key passphrases/wrapping keys are stored in **Android Keystore (StrongBox / TEE)** with biometric gate (`BiometricPrompt`).
- **iOS**: `aarch64-apple-ios`, `aarch64-apple-ios-sim` XCFramework consuming `ctgraph_ffi.h` (`CtgraphBridge.swift`). Private key wrapping keys are stored in **iOS Secure Enclave / Keychain** (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).

## Offline-First & Access Modes
- Public-key-only mode works offline for container inspection, signature verification, and encryption to recipients.
- Private-key recovery requires hardware-backed keystore unlock + optional rate-limited user authorization code.
- Resumable chunk sync checkpoints are persisted in app-private encrypted SQLite/JSON journals.
