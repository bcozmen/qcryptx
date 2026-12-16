"""Encrypt and decrypt UTF-8 text with AES-256-GCM."""

from qcryptx import PyCrypt
from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider


def main() -> None:
    crypto = PyCrypt()
    key = AESGCMProvider.generate_key()
    encrypted = crypto.encrypt_text(
        "Confidential information",
        method="symmetric",
        key=key,
    )
    decrypted = crypto.decrypt_text(encrypted, key=key)
    print(decrypted)


if __name__ == "__main__":
    main()
