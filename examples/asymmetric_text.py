"""Encrypt and decrypt UTF-8 text with an RSA key pair."""

from qcryptx import PyCrypt
from qcryptx.algorithms.asymmetric.rsa import RSAProvider


def main() -> None:
    crypto = PyCrypt()
    private_key, public_key = RSAProvider.generate_keypair()
    encrypted = crypto.encrypt_text(
        "Secret message",
        method="asymmetric",
        public_key=public_key,
    )
    decrypted = crypto.decrypt_text(encrypted, private_key=private_key)
    print(decrypted)


if __name__ == "__main__":
    main()
