import secrets

from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True, slots=True)
class EncryptedData:
    nonce: bytes
    ciphertext: bytes


class AESGCMProvider:
    KEY_SIZE = 32
    NONCE_SIZE = 12
    TAG_SIZE = 16

    @staticmethod
    def generate_key() -> bytes:
        return AESGCM.generate_key(bit_length=256)

    @classmethod
    def _validate_key(cls, key: bytes) -> None:
        if not isinstance(key, bytes):
            raise TypeError("Key must be bytes.")

        if len(key) != cls.KEY_SIZE:
            raise ValueError("AES-256 requires a 32-byte key.")

    @classmethod
    def encrypt(cls, data: bytes, key: bytes, associated_data: bytes | None = None) -> EncryptedData:
        cls._validate_key(key)

        if not isinstance(data, bytes):
            raise TypeError("Data must be bytes.")

        nonce = secrets.token_bytes(cls.NONCE_SIZE)

        aes = AESGCM(key)

        ciphertext = aes.encrypt(nonce, data, associated_data)

        return EncryptedData(nonce=nonce, ciphertext=ciphertext)

    @classmethod
    def decrypt(cls, encrypted: EncryptedData, key: bytes, associated_data: bytes | None = None) -> bytes:
        cls._validate_key(key)

        if not isinstance(encrypted, EncryptedData):
            raise TypeError("Invalid encrypted data.")

        if len(encrypted.nonce) != cls.NONCE_SIZE:
            raise ValueError("Invalid nonce size.")

        if len(encrypted.ciphertext) < cls.TAG_SIZE:
            raise ValueError("Invalid ciphertext.")

        aes = AESGCM(key)

        return aes.decrypt(encrypted.nonce, encrypted.ciphertext, associated_data)
