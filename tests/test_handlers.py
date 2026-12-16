import pytest

from qcryptx.handlers import TextHandler, FileHandler
from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider
from qcryptx.algorithms.asymmetric.rsa import RSAProvider
from qcryptx.formats.container import PyCRContainer
from qcryptx.formats.exceptions import DecryptionError, InvalidContainerError


def test_text_password_encryption():

    message = "Hello PyCrypt!"

    encrypted = TextHandler.encrypt(
        message,
        method="password",
        password="test-password",
    )

    decrypted = TextHandler.decrypt(
        encrypted,
        password="test-password",
    )

    assert decrypted == message


def test_text_wrong_password():

    encrypted = TextHandler.encrypt(
        "Secret message",
        method="password",
        password="correct-password",
    )

    with pytest.raises(DecryptionError):
        TextHandler.decrypt(
            encrypted,
            password="wrong-password",
        )


def test_file_password_encryption(tmp_path):

    source = tmp_path / "original.txt"
    encrypted = tmp_path / "encrypted.pycr"
    decrypted = tmp_path / "decrypted.txt"

    content = b"Hello from the file handler!"

    source.write_bytes(content)

    FileHandler.encrypt(
        str(source),
        str(encrypted),
        method="password",
        password="test-password",
    )

    FileHandler.decrypt(
        str(encrypted),
        str(decrypted),
        password="test-password",
    )

    assert decrypted.read_bytes() == content


def test_file_symmetric_encryption(tmp_path):

    source = tmp_path / "original.txt"
    encrypted = tmp_path / "encrypted.pycr"
    decrypted = tmp_path / "decrypted.txt"

    source.write_bytes(b"Secret file contents")

    key = AESGCMProvider.generate_key()

    FileHandler.encrypt(
        str(source),
        str(encrypted),
        method="symmetric",
        key=key,
    )

    FileHandler.decrypt(
        str(encrypted),
        str(decrypted),
        key=key,
    )

    assert decrypted.read_bytes() == source.read_bytes()


def test_no_overwrite(tmp_path):

    source = tmp_path / "original.txt"
    encrypted = tmp_path / "encrypted.pycr"

    source.write_bytes(b"Secret")
    encrypted.write_bytes(b"Existing content")

    with pytest.raises(FileExistsError):
        FileHandler.encrypt(
            str(source),
            str(encrypted),
            method="password",
            password="test-password",
        )

    assert encrypted.read_bytes() == b"Existing content"


def test_text_symmetric_encryption_round_trips_unicode():
    message = "Привет 🔐 — café"
    key = AESGCMProvider.generate_key()
    encrypted = TextHandler.encrypt(message, method="symmetric", key=key)

    assert TextHandler.decrypt(encrypted, key=key) == message


def test_text_asymmetric_encryption():
    private_key, public_key = RSAProvider.generate_keypair()
    message = "RSA text 🔒"
    encrypted = TextHandler.encrypt(message, method="asymmetric", public_key=public_key)

    assert TextHandler.decrypt(encrypted, private_key=private_key) == message


@pytest.mark.parametrize("value", [b"not text", None])
def test_text_encrypt_requires_string(value):
    with pytest.raises(TypeError, match="string"):
        TextHandler.encrypt(value, method="password", password="test-password")


def test_text_encrypt_rejects_unknown_method():
    with pytest.raises(ValueError, match="Unsupported encryption method"):
        TextHandler.encrypt("message", method="unknown")


def test_text_decrypt_rejects_non_utf8_plaintext():
    key = AESGCMProvider.generate_key()
    encrypted = PyCRContainer.encrypt_symmetric(b"\xff", key)

    with pytest.raises(ValueError, match="valid UTF-8"):
        TextHandler.decrypt(encrypted, key=key)


def test_file_asymmetric_encryption(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycr"
    decrypted = tmp_path / "nested" / "decrypted.bin"
    source.write_bytes(b"asymmetric file payload")
    private_key, public_key = RSAProvider.generate_keypair()

    FileHandler.encrypt(str(source), str(encrypted), method="asymmetric", public_key=public_key)
    FileHandler.decrypt(str(encrypted), str(decrypted), private_key=private_key)

    assert decrypted.read_bytes() == source.read_bytes()


def test_file_empty_content_round_trip(tmp_path):
    source = tmp_path / "empty"
    encrypted = tmp_path / "empty.pycr"
    decrypted = tmp_path / "restored"
    source.write_bytes(b"")
    key = AESGCMProvider.generate_key()

    FileHandler.encrypt(str(source), str(encrypted), method="symmetric", key=key)
    FileHandler.decrypt(str(encrypted), str(decrypted), key=key)

    assert decrypted.read_bytes() == b""


def test_file_handler_rejects_missing_input(tmp_path):
    with pytest.raises(FileNotFoundError, match="Input file not found"):
        FileHandler.encrypt(str(tmp_path / "missing"), str(tmp_path / "output"), method="symmetric")


def test_file_handler_rejects_unknown_method_without_output(tmp_path):
    source = tmp_path / "source"
    output = tmp_path / "output"
    source.write_bytes(b"data")

    with pytest.raises(ValueError, match="Unsupported encryption method"):
        FileHandler.encrypt(str(source), str(output), method="unknown")

    assert not output.exists()


def test_file_size_limit_is_enforced(tmp_path, monkeypatch):
    source = tmp_path / "oversized"
    output = tmp_path / "output.pycr"
    source.write_bytes(b"123456")
    monkeypatch.setattr(FileHandler, "MAX_FILE_SIZE", 5)

    with pytest.raises(ValueError, match="64 MB limit"):
        FileHandler.encrypt(str(source), str(output), method="symmetric", key=b"k" * 32)

    assert not output.exists()


def test_failed_decryption_does_not_create_output(tmp_path):
    encrypted = tmp_path / "invalid.pycr"
    output = tmp_path / "decrypted"
    encrypted.write_bytes(b"not a container")

    with pytest.raises(InvalidContainerError):
        FileHandler.decrypt(str(encrypted), str(output), key=b"k" * 32)

    assert not output.exists()


def test_decrypt_does_not_overwrite_existing_file(tmp_path):
    source = tmp_path / "source"
    encrypted = tmp_path / "encrypted.pycr"
    output = tmp_path / "decrypted"
    existing = b"keep this file"
    key = AESGCMProvider.generate_key()
    source.write_bytes(b"plaintext")
    FileHandler.encrypt(str(source), str(encrypted), method="symmetric", key=key)
    output.write_bytes(existing)

    with pytest.raises(FileExistsError):
        FileHandler.decrypt(str(encrypted), str(output), key=key)

    assert output.read_bytes() == existing
