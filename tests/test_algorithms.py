from dataclasses import replace

import pytest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider
from qcryptx.algorithms.password.password_cipher import PasswordCipher
from qcryptx.algorithms.asymmetric.rsa import RSAProvider


@pytest.mark.parametrize("message", [b"", b"Hello AES!", bytes(range(256))])
def test_aes_encryption(message):

    key = AESGCMProvider.generate_key()

    encrypted = AESGCMProvider.encrypt(message, key)
    decrypted = AESGCMProvider.decrypt(encrypted, key)

    assert decrypted == message


def test_aes_rejects_wrong_key_and_tampering():
    key = AESGCMProvider.generate_key()
    encrypted = AESGCMProvider.encrypt(b"authenticated", key)
    wrong_key = AESGCMProvider.generate_key()
    tampered = replace(encrypted, ciphertext=encrypted.ciphertext[:-1] + bytes([encrypted.ciphertext[-1] ^ 1]))

    with pytest.raises(InvalidTag):
        AESGCMProvider.decrypt(encrypted, wrong_key)

    with pytest.raises(InvalidTag):
        AESGCMProvider.decrypt(tampered, key)


def test_aes_associated_data_is_authenticated():
    key = AESGCMProvider.generate_key()
    encrypted = AESGCMProvider.encrypt(b"payload", key, associated_data=b"header")

    assert AESGCMProvider.decrypt(encrypted, key, associated_data=b"header") == b"payload"
    with pytest.raises(InvalidTag):
        AESGCMProvider.decrypt(encrypted, key, associated_data=b"other header")


@pytest.mark.parametrize(
    ("data", "key", "exception"),
    [
        ("not bytes", b"k" * AESGCMProvider.KEY_SIZE, TypeError),
        (b"data", "not bytes", TypeError),
        (b"data", b"short", ValueError),
    ],
)
def test_aes_encrypt_validates_inputs(data, key, exception):
    with pytest.raises(exception):
        AESGCMProvider.encrypt(data, key)


def test_aes_decrypt_rejects_malformed_data():
    key = AESGCMProvider.generate_key()
    encrypted = AESGCMProvider.encrypt(b"payload", key)

    with pytest.raises(TypeError):
        AESGCMProvider.decrypt(b"not encrypted data", key)
    with pytest.raises(ValueError, match="nonce"):
        AESGCMProvider.decrypt(replace(encrypted, nonce=b"short"), key)
    with pytest.raises(ValueError, match="ciphertext"):
        AESGCMProvider.decrypt(replace(encrypted, ciphertext=b""), key)


@pytest.fixture(scope="module")
def encrypted_password_data():
    return PasswordCipher.encrypt(b"Hello Password!", "strong-password")


def test_password_encryption(encrypted_password_data):
    message = b"Hello Password!"

    decrypted = PasswordCipher.decrypt(encrypted_password_data, "strong-password")

    assert decrypted == message


def test_password_wrong_password(encrypted_password_data):
    with pytest.raises(InvalidTag):
        PasswordCipher.decrypt(encrypted_password_data, "wrong-password")


@pytest.mark.parametrize(
    ("data", "password", "exception"),
    [
        ("not bytes", "valid-password", TypeError),
        (b"data", "", ValueError),
        (b"data", None, ValueError),
    ],
)
def test_password_encrypt_validates_inputs(data, password, exception):
    with pytest.raises(exception):
        PasswordCipher.encrypt(data, password)


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("salt", b"short", "salt"),
        ("salt", "not bytes", "salt"),
        ("nonce", b"short", "nonce"),
        ("nonce", "not bytes", "nonce"),
        ("ciphertext", b"short", "ciphertext"),
        ("ciphertext", "not bytes", "ciphertext"),
    ],
)
def test_password_decrypt_rejects_malformed_data(encrypted_password_data, field, value, error):
    with pytest.raises(ValueError, match=error):
        PasswordCipher.decrypt(replace(encrypted_password_data, **{field: value}), "strong-password")


def test_password_decrypt_rejects_wrong_data_type():
    with pytest.raises(TypeError):
        PasswordCipher.decrypt(b"not encrypted data", "password")


@pytest.fixture(scope="module")
def rsa_keypair():
    return RSAProvider.generate_keypair()


def test_rsa_encryption(rsa_keypair):
    private_key, public_key = rsa_keypair

    message = b"Hello RSA!"

    encrypted = RSAProvider.encrypt(
        message,
        public_key,
    )

    decrypted = RSAProvider.decrypt(
        encrypted,
        private_key,
    )

    assert decrypted == message


@pytest.mark.parametrize("message", [b"", b"Hello RSA!", bytes(range(256))])
def test_rsa_round_trip_messages(message, rsa_keypair):
    private_key, public_key = rsa_keypair
    encrypted = RSAProvider.encrypt(message, public_key)

    assert RSAProvider.decrypt(encrypted, private_key) == message


def test_rsa_rejects_tampering_and_wrong_key(rsa_keypair):
    private_key, public_key = rsa_keypair
    encrypted = RSAProvider.encrypt(b"authenticated", public_key)
    changed_ciphertext = replace(
        encrypted,
        ciphertext=encrypted.ciphertext[:-1] + bytes([encrypted.ciphertext[-1] ^ 1]),
    )
    changed_encrypted_key = replace(encrypted, encrypted_key=b"\x00" * len(encrypted.encrypted_key))

    with pytest.raises(InvalidTag):
        RSAProvider.decrypt(changed_ciphertext, private_key)
    with pytest.raises(ValueError):
        RSAProvider.decrypt(changed_encrypted_key, private_key)


def test_rsa_rejects_invalid_inputs_and_malformed_data(rsa_keypair):
    private_key, public_key = rsa_keypair
    encrypted = RSAProvider.encrypt(b"payload", public_key)
    small_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    with pytest.raises(TypeError):
        RSAProvider.encrypt("not bytes", public_key)
    with pytest.raises(TypeError):
        RSAProvider.encrypt(b"payload", b"not a public key")
    with pytest.raises(ValueError, match="3072"):
        RSAProvider.encrypt(b"payload", small_private_key.public_key())
    with pytest.raises(TypeError):
        RSAProvider.decrypt(encrypted, b"not a private key")
    with pytest.raises(ValueError, match="encrypted key size"):
        RSAProvider.decrypt(replace(encrypted, encrypted_key=b"short"), private_key)
    with pytest.raises(ValueError, match="nonce"):
        RSAProvider.decrypt(replace(encrypted, nonce=b"short"), private_key)
    with pytest.raises(ValueError, match="ciphertext"):
        RSAProvider.decrypt(replace(encrypted, ciphertext=b""), private_key)
