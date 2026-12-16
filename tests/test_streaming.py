import pytest

from qcryptx.handlers.streaming_handler import StreamingHandler

from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider


def test_symmetric_streaming(tmp_path):

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    original = b"A" * (3 * 1024 * 1024 + 500)

    source.write_bytes(original)

    key = AESGCMProvider.generate_key()

    StreamingHandler.encrypt_file(
        source,
        encrypted,
        key=key,
        chunk_size=1024 * 1024,
    )

    StreamingHandler.decrypt_file(
        encrypted,
        decrypted,
        key=key,
    )

    assert decrypted.read_bytes() == original


def test_password_streaming(tmp_path):

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    original = b"Password protected file"

    source.write_bytes(original)

    StreamingHandler.encrypt_file(
        source,
        encrypted,
        password="strong-password",
    )

    StreamingHandler.decrypt_file(
        encrypted,
        decrypted,
        password="strong-password",
    )

    assert decrypted.read_bytes() == original


def test_empty_file(tmp_path):

    source = tmp_path / "empty.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    source.write_bytes(b"")

    key = AESGCMProvider.generate_key()

    StreamingHandler.encrypt_file(
        source,
        encrypted,
        key=key,
    )

    StreamingHandler.decrypt_file(
        encrypted,
        decrypted,
        key=key,
    )

    assert decrypted.read_bytes() == b""


def test_wrong_password(tmp_path):

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    source.write_bytes(b"Secret information")

    StreamingHandler.encrypt_file(
        source,
        encrypted,
        password="correct-password",
    )

    with pytest.raises(Exception):

        StreamingHandler.decrypt_file(
            encrypted,
            decrypted,
            password="wrong-password",
        )

    assert not decrypted.exists()


def test_tampered_file(tmp_path):

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    source.write_bytes(b"A" * 10000)

    key = AESGCMProvider.generate_key()

    StreamingHandler.encrypt_file(
        source,
        encrypted,
        key=key,
    )

    data = bytearray(encrypted.read_bytes())

    data[-1] ^= 1

    encrypted.write_bytes(data)

    with pytest.raises(Exception):

        StreamingHandler.decrypt_file(
            encrypted,
            decrypted,
            key=key,
        )

    assert not decrypted.exists()


def test_truncated_file(tmp_path):

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    source.write_bytes(b"A" * 10000)

    key = AESGCMProvider.generate_key()

    StreamingHandler.encrypt_file(
        source,
        encrypted,
        key=key,
    )

    data = encrypted.read_bytes()

    encrypted.write_bytes(data[:-10])

    with pytest.raises(Exception):

        StreamingHandler.decrypt_file(
            encrypted,
            decrypted,
            key=key,
        )

    assert not decrypted.exists()
