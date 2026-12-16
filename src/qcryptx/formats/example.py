"""Runnable demonstrations of the qcryptx container encryption modes."""

from qcryptx.algorithms.asymmetric.rsa import RSAProvider
from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider
from qcryptx.formats.container import PyCRContainer


def main() -> None:
    message = b"Confidential information"

    password_container = PyCRContainer.encrypt_password(message, password="my-password")
    password_plaintext = PyCRContainer.decrypt(password_container, password="my-password")
    print(password_plaintext.decode("utf-8"))

    key = AESGCMProvider.generate_key()
    symmetric_container = PyCRContainer.encrypt_symmetric(message, key)
    symmetric_plaintext = PyCRContainer.decrypt(symmetric_container, key=key)
    print(symmetric_plaintext.decode("utf-8"))

    private_key, public_key = RSAProvider.generate_keypair()
    asymmetric_container = PyCRContainer.encrypt_asymmetric(message, public_key)
    asymmetric_plaintext = PyCRContainer.decrypt(asymmetric_container, private_key=private_key)
    print(asymmetric_plaintext.decode("utf-8"))


if __name__ == "__main__":
    main()
