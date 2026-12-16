from cryptography.hazmat.primitives import serialization


class KeySerializer:
    @staticmethod
    def export_private_key(private_key, password: str) -> bytes:
        if not isinstance(password, str) or not password:
            raise ValueError("A valid password is required.")

        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                password.encode("utf-8")
            ),
        )

    @staticmethod
    def export_public_key(public_key) -> bytes:
        return public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)

    @staticmethod
    def import_private_key(data: bytes, password: str):
        if not isinstance(data, bytes):
            raise TypeError("Private key data must be bytes.")

        if not isinstance(password, str) or not password:
            raise ValueError("A valid password is required.")

        return serialization.load_pem_private_key(data, password=password.encode("utf-8"))

    @staticmethod
    def import_public_key(data: bytes):
        if not isinstance(data, bytes):
            raise TypeError("Public key data must be bytes.")

        return serialization.load_pem_public_key(data)
