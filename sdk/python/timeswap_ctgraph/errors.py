"""Error hierarchy for TIME-SWAP .CTgraph."""


class CtgraphError(Exception):
    """Base exception for all TIME-SWAP .CTgraph operations."""


class UnsafeArchivePathError(CtgraphError):
    """Raised when a ZIP entry violates path safety (ZIP Slip, traversal, symlink)."""


class MalformedContainerError(CtgraphError):
    """Raised when .CTgraph structure or frame headers are malformed."""


class CryptoError(CtgraphError):
    """Raised when a low-level cryptographic primitive fails."""


class AuthenticationFailedError(CtgraphError):
    """Raised when an AEAD tag fails verification."""


class SignatureInvalidError(CtgraphError):
    """Raised when an Ed25519 manifest signature fails verification."""


class AccessDeniedError(CtgraphError):
    """Raised when private key access is missing or mismatched."""


class UserCodeRejectedError(CtgraphError):
    """Raised when a user authorization code is wrong, expired, or unbound."""


class RateLimitedError(CtgraphError):
    """Raised when user authorization code rate limits are exceeded."""

    def __init__(self, retry_after_secs: int) -> None:
        super().__init__(f"Rate limit exceeded; retry after {retry_after_secs}s")
        self.retry_after_secs = retry_after_secs


class KeyUnavailableError(CtgraphError):
    """Raised when a required key version envelope is missing or revoked."""


class InsufficientRedundancyError(CtgraphError):
    """Raised when surviving shards fall below the Reed-Solomon threshold."""


class IntegrityFailedError(CtgraphError):
    """Raised when a Merkle hash or final file SHA-256 verification fails."""


class DestinationExistsError(CtgraphError):
    """Raised when recovery refuses to overwrite an existing file."""


class RotationError(CtgraphError):
    """Raised on rotation policy violation or incomplete rotation transaction."""


class AuthenticityError(CtgraphError):
    """Raised when anti-clone authenticity verification fails."""


class RollbackDetectedError(AuthenticityError):
    """Raised when an older key version or regressed container state is detected."""


class QuarantinedContainerError(AuthenticityError):
    """Raised when an untrusted, counterfeit, or malformed container is quarantined."""

