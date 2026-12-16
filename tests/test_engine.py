import pytest

from qcryptx import PyCrypt

from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider
from qcryptx.algorithms.asymmetric.rsa import RSAProvider


@pytest.fixture
def crypto():
    return PyCrypt()


def test_password_text(crypto):

    encrypted = crypto.encrypt_text(
        "Hello PyCrypt",
        method="password",
        password="test-password",
    )

    decrypted = crypto.decrypt_text(
        encrypted,
        password="test-password",
    )

    assert decrypted == "Hello PyCrypt"


def test_symmetric_text(crypto):

    key = AESGCMProvider.generate_key()

    encrypted = crypto.encrypt_text(
        "Secret",
        method="symmetric",
        key=key,
    )

    assert crypto.decrypt_text(
        encrypted,
        key=key,
    ) == "Secret"


def test_asymmetric_text(crypto):

    private_key, public_key = RSAProvider.generate_keypair()

    encrypted = crypto.encrypt_text(
        "Secret",
        method="asymmetric",
        public_key=public_key,
    )

    assert crypto.decrypt_text(
        encrypted,
        private_key=private_key,
    ) == "Secret"


def test_password_file(crypto, tmp_path):

    source = tmp_path / "source.txt"
    encrypted = tmp_path / "encrypted.pycr"
    decrypted = tmp_path / "decrypted.txt"

    source.write_text("Hello file encryption!")

    crypto.encrypt_file(
        source,
        encrypted,
        method="password",
        password="test-password",
    )

    crypto.decrypt_file(
        encrypted,
        decrypted,
        password="test-password",
    )

    assert decrypted.read_text() == "Hello file encryption!"


def test_streaming_file(crypto, tmp_path):

    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"

    source.write_bytes(b"A" * (3 * 1024 * 1024))

    crypto.encrypt_file(
        source,
        encrypted,
        method="password",
        password="test-password",
        streaming=True,
    )

    crypto.decrypt_file(
        encrypted,
        decrypted,
        password="test-password",
    )

    assert source.read_bytes() == decrypted.read_bytes()


def test_invalid_mode(crypto):

    with pytest.raises(ValueError):

        crypto.encrypt_text(
            "Hello",
            method="invalid",
            password="test",
        )


@pytest.mark.parametrize(
    ("streaming", "expected_extension"),
    [(False, ".pycr"), (True, ".pycs")],
)
def test_default_file_extension_matches_container_format(crypto, tmp_path, streaming, expected_extension):
    class CaptureEngine:
        output_path = None

        def encrypt_file(self, input_path, output_path, options):
            self.output_path = output_path

    capture = CaptureEngine()
    crypto.engine = capture
    input_path = tmp_path / "sample.bin"

    crypto.encrypt_file(
        input_path,
        method="password",
        password="test-password",
        streaming=streaming,
    )

    assert capture.output_path == str(input_path) + expected_extension
