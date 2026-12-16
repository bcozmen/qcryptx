"""Encrypt and decrypt UTF-8 text with a password."""

from qcryptx import PyCrypt


def main() -> None:
    crypto = PyCrypt()
    encrypted = crypto.encrypt_text(
        "Hello from qcryptx!",
        method="password",
        password="my-secret-password",  # Demo only; don't hard-code real passwords.
    )
    decrypted = crypto.decrypt_text(
        encrypted,
        password="my-secret-password",
    )
    print(decrypted)


if __name__ == "__main__":
    main()
