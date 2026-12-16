class PyCryptError(Exception):
    """Base PyCrypt exception."""


class InvalidConfigurationError(PyCryptError):
    """Invalid encryption configuration."""


class UnsupportedOperationError(PyCryptError):
    """Requested operation is not supported."""


class EncryptionOperationError(PyCryptError):
    """Encryption operation failed."""


class DecryptionOperationError(PyCryptError):
    """Decryption operation failed."""
