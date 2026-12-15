package io.timeswap.ctgraph

/**
 * Kotlin JNI bridge to `libctgraph_ffi.so` compiled from `crates/ctgraph-ffi`.
 * Private key bundles are encrypted at rest and unlocked only via Android Keystore / BiometricPrompt.
 */
object CtgraphNativeBridge {
    init {
        System.loadLibrary("ctgraph_ffi")
    }

    external fun generateKeypairJson(keyId: String, includeRsa4096: Boolean): String
    external fun inspectContainerJson(containerPath: String, trustedPublicJson: String?): String
    external fun createContainerJson(
        outputPath: String,
        filesJson: String,
        recipientPublicJson: String,
        signerPrivateJson: String?,
        cipherId: Int
    ): String
    external fun recoverContainerJson(
        containerPath: String,
        outputDir: String,
        privateKeyJson: String?,
        trustedSignerJson: String?
    ): String
}
