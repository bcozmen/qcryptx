class ContainerError(Exception):
    """Base container exception."""


class InvalidContainerError(ContainerError):
    """Container structure is invalid."""


class UnsupportedVersionError(ContainerError):
    """Container version is unsupported."""


class UnsupportedAlgorithmError(ContainerError):
    """Encryption algorithm is unsupported."""


class DecryptionError(ContainerError):
    """Decryption or authentication failed."""
