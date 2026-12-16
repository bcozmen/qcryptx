from dataclasses import dataclass
from typing import Optional

from qcryptx.core.interfaces import EncryptionMode


@dataclass
class EncryptionOptions:
    mode: EncryptionMode

    key: Optional[bytes] = None
    password: Optional[str] = None
    public_key: object = None

    streaming: bool = False
    chunk_size: int = 1024 * 1024

    def validate(self):
        if self.mode == EncryptionMode.SYMMETRIC:
            if self.key is None or len(self.key) != 32:
                raise ValueError("Symmetric encryption requires a 32-byte AES key.")

        elif self.mode == EncryptionMode.PASSWORD:
            if not isinstance(self.password, str) or not self.password:
                raise ValueError("Password encryption requires a password.")

        elif self.mode == EncryptionMode.ASYMMETRIC:
            if self.public_key is None:
                raise ValueError("Asymmetric encryption requires a public key.")

        else:
            raise ValueError("Unsupported encryption mode.")

        if self.streaming:
            if self.mode == EncryptionMode.ASYMMETRIC:
                raise NotImplementedError("Asymmetric streaming encryption is not implemented.")

            if not 1 <= self.chunk_size <= 16 * 1024 * 1024:
                raise ValueError("Invalid streaming chunk size.")
