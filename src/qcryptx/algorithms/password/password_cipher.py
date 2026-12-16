import secrets

from dataclasses import dataclass

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True, slots=True)
class PasswordEncryptedData:
    salt: bytes
    nonce: bytes
    ciphertext: bytes


class PasswordCipher:
    SALT_SIZE = 16
    NONCE_SIZE = 12
    KEY_SIZE = 32
    TAG_SIZE = 16

    TIME_COST = 4
    MEMORY_COST = 262144
    PARALLELISM = 4


    @classmethod
    def derive_key(cls, password: str, salt: bytes) -> bytes:
        if not isinstance(password, str) or not password:
            raise ValueError("A valid password is required.")

        if not isinstance(salt, bytes) or len(salt) != cls.SALT_SIZE:
            raise ValueError("Invalid salt.")

        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=cls.TIME_COST,
            memory_cost=cls.MEMORY_COST,
            parallelism=cls.PARALLELISM,
            hash_len=cls.KEY_SIZE,
            type=Type.ID,
        )

    @classmethod
    def encrypt(cls, data: bytes, password: str) -> PasswordEncryptedData:
        if not isinstance(data, bytes):
            raise TypeError("Data must be bytes.")

        salt = secrets.token_bytes(cls.SALT_SIZE)
        nonce = secrets.token_bytes(cls.NONCE_SIZE)

        key = cls.derive_key(password, salt)

        ciphertext = AESGCM(key).encrypt(nonce, data, None)

        return PasswordEncryptedData(salt=salt, nonce=nonce, ciphertext=ciphertext)

    @classmethod
    def decrypt(cls, encrypted: PasswordEncryptedData, password: str) -> bytes:
        if not isinstance(encrypted, PasswordEncryptedData):
            raise TypeError("Invalid encrypted data.")

        if not isinstance(encrypted.salt, bytes):
            raise ValueError("Invalid salt.")

        if len(encrypted.salt) != cls.SALT_SIZE:
            raise ValueError("Invalid salt size.")

        if not isinstance(encrypted.nonce, bytes):
            raise ValueError("Invalid nonce.")

        if len(encrypted.nonce) != cls.NONCE_SIZE:
            raise ValueError("Invalid nonce size.")

        if not isinstance(encrypted.ciphertext, bytes):
            raise ValueError("Invalid ciphertext.")

        if len(encrypted.ciphertext) < cls.TAG_SIZE:
            raise ValueError("Invalid ciphertext.")

        key = cls.derive_key(password, encrypted.salt)

        return AESGCM(key).decrypt(encrypted.nonce, encrypted.ciphertext, None)
