import secrets
import struct

from argon2.low_level import hash_secret_raw, Type

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from qcryptx.formats.header import ContainerHeader
from qcryptx.formats.exceptions import (
    InvalidContainerError,
    UnsupportedVersionError,
    UnsupportedAlgorithmError,
    DecryptionError,
)


class PyCRContainer:

    MAGIC = b"PYCR"
    VERSION = 1

    NONCE_SIZE = 12
    KEY_SIZE = 32
    SALT_SIZE = 16

    MAX_HEADER_SIZE = 65536

    ARGON_TIME = 3
    ARGON_MEMORY = 65536
    ARGON_PARALLELISM = 4

    @classmethod
    def _derive_password_key(cls, password, salt):
        if not isinstance(password, str) or not password:
            raise ValueError("A non-empty password is required.")

        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=cls.ARGON_TIME,
            memory_cost=cls.ARGON_MEMORY,
            parallelism=cls.ARGON_PARALLELISM,
            hash_len=cls.KEY_SIZE,
            type=Type.ID,
        )

    @classmethod
    def _build_container(cls, header, key, data):
        nonce = secrets.token_bytes(cls.NONCE_SIZE)

        header["nonce"] = ContainerHeader.encode_bytes(nonce)

        # Serialize header before encryption.
        # These exact bytes become authenticated associated data.
        header_bytes = ContainerHeader.encode(header)

        if len(header_bytes) > cls.MAX_HEADER_SIZE:
            raise ValueError("Header exceeds maximum size.")

        aes = AESGCM(key)

        ciphertext = aes.encrypt(nonce, data, header_bytes)

        prefix = (cls.MAGIC + struct.pack(">BI", cls.VERSION, len(header_bytes)))

        return prefix + header_bytes + ciphertext

    @classmethod
    def encrypt_symmetric(cls, data: bytes, key: bytes, content_type="application/octet-stream") -> bytes:
        if len(key) != cls.KEY_SIZE:
            raise ValueError("Expected a 32-byte AES key.")

        header = {
            "algorithm": "AES-256-GCM",
            "mode": "symmetric",
            "metadata": {
                "content_type": content_type,
            },
        }
        return cls._build_container(header, key, data)

    @classmethod
    def encrypt_password(cls, data: bytes, password: str, content_type="application/octet-stream") -> bytes:
        salt = secrets.token_bytes(cls.SALT_SIZE)

        key = cls._derive_password_key(password, salt)

        header = {
            "algorithm": "AES-256-GCM",
            "mode": "password",
            "kdf": {
                "algorithm": "Argon2id",
                "salt": ContainerHeader.encode_bytes(salt),
                "time_cost": cls.ARGON_TIME,
                "memory_cost": cls.ARGON_MEMORY,
                "parallelism": cls.ARGON_PARALLELISM,
            },
            "metadata": {
                "content_type": content_type,
            },
        }

        return cls._build_container(header, key, data)

    @classmethod
    def encrypt_asymmetric(cls, data: bytes, public_key, content_type="application/octet-stream") -> bytes:
        aes_key = secrets.token_bytes(cls.KEY_SIZE)

        encrypted_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(
                    algorithm=hashes.SHA256()
                ),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        header = {
            "algorithm": "AES-256-GCM",
            "mode": "asymmetric",
            "key_encryption": "RSA-OAEP-SHA256",
            "encrypted_key": ContainerHeader.encode_bytes(
                encrypted_key
            ),
            "metadata": {
                "content_type": content_type,
            },
        }

        return cls._build_container(header, aes_key, data)

    @classmethod
    def _parse(cls, container: bytes):
        minimum_size = 9 + 1 + 16

        if len(container) < minimum_size:
            raise InvalidContainerError("Container is too small.")

        if container[:4] != cls.MAGIC:
            raise InvalidContainerError("Invalid container signature.")

        version, header_length = struct.unpack(">BI", container[4:9])

        if version != cls.VERSION:
            raise UnsupportedVersionError(
                f"Unsupported version: {version}"
            )

        if not 1 <= header_length <= cls.MAX_HEADER_SIZE:
            raise InvalidContainerError("Invalid header length.")

        header_end = 9 + header_length

        if len(container) < header_end + 16:
            raise InvalidContainerError("Incomplete container.")

        header_bytes = container[9:header_end]
        ciphertext = container[header_end:]

        try:
            header = ContainerHeader.decode(header_bytes)
        except Exception as exc:
            raise InvalidContainerError("Invalid header.") from exc

        return header, header_bytes, ciphertext

    @classmethod
    def decrypt(cls, container: bytes, key=None, password=None, private_key=None) -> bytes:
        try:
            header, header_bytes, ciphertext = cls._parse(container)

            if header.get("algorithm") != "AES-256-GCM":
                raise UnsupportedAlgorithmError(
                    "Unsupported encryption algorithm."
                )

            nonce = ContainerHeader.decode_bytes(header["nonce"])

            if len(nonce) != cls.NONCE_SIZE:
                raise InvalidContainerError("Invalid nonce.")

            mode = header.get("mode")

            if mode == "symmetric":
                if key is None or len(key) != cls.KEY_SIZE:
                    raise ValueError("A valid AES key is required.")

                aes_key = key

            elif mode == "password":
                if password is None:
                    raise ValueError("Password is required.")

                kdf = header["kdf"]

                if kdf.get("algorithm") != "Argon2id":
                    raise UnsupportedAlgorithmError("Unsupported KDF.")

                # Accept only the parameters supported by this version.
                if (
                    kdf.get("time_cost") != cls.ARGON_TIME
                    or kdf.get("memory_cost") != cls.ARGON_MEMORY
                    or kdf.get("parallelism") != cls.ARGON_PARALLELISM
                ):
                    raise InvalidContainerError("Unsupported KDF parameters.")

                salt = ContainerHeader.decode_bytes(kdf["salt"])

                if len(salt) != cls.SALT_SIZE:
                    raise InvalidContainerError("Invalid salt.")

                aes_key = cls._derive_password_key(password, salt)

            elif mode == "asymmetric":
                if private_key is None:
                    raise ValueError("Private key is required.")

                if header.get("key_encryption") != "RSA-OAEP-SHA256":
                    raise UnsupportedAlgorithmError("Unsupported key encryption algorithm.")

                encrypted_key = ContainerHeader.decode_bytes(header["encrypted_key"])

                aes_key = private_key.decrypt(
                    encrypted_key,
                    padding.OAEP(
                        mgf=padding.MGF1(
                            algorithm=hashes.SHA256()
                        ),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )

                if len(aes_key) != cls.KEY_SIZE:
                    raise InvalidContainerError("Invalid recovered encryption key.")

            else:
                raise UnsupportedAlgorithmError("Unsupported encryption mode.")

            return AESGCM(aes_key).decrypt(nonce, ciphertext, header_bytes)

        except (InvalidContainerError,UnsupportedVersionError, UnsupportedAlgorithmError):
            raise

        except Exception as exc:
            raise DecryptionError(
                "Decryption failed. Check the key, password "
                "and container integrity."
            ) from exc
