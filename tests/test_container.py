import json
import struct

import pytest

from qcryptx.formats.container import PyCRContainer
from qcryptx.formats.exceptions import (
    DecryptionError,
    InvalidContainerError,
    UnsupportedAlgorithmError,
    UnsupportedVersionError,
)
from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider
from qcryptx.algorithms.asymmetric.rsa import RSAProvider


def _rewrite_header(container, update):
    header_length = struct.unpack(">I", container[5:9])[0]
    header_start = 9
    header_end = header_start + header_length
    header = json.loads(container[header_start:header_end])
    update(header)
    header_bytes = json.dumps(
        header,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    prefix = container[:4] + struct.pack(">BI", container[4], len(header_bytes))
    return prefix + header_bytes + container[header_end:]


def test_symmetric_container():

    data = b"Secret symmetric message"

    key = AESGCMProvider.generate_key()

    encrypted = PyCRContainer.encrypt_symmetric(
        data,
        key,
    )

    decrypted = PyCRContainer.decrypt(
        encrypted,
        key=key,
    )

    assert decrypted == data


@pytest.mark.parametrize("data", [b"", bytes(range(256))])
def test_symmetric_container_round_trips_edge_case_data(data):
    key = AESGCMProvider.generate_key()
    container = PyCRContainer.encrypt_symmetric(data, key)

    assert PyCRContainer.decrypt(container, key=key) == data


def test_password_container():

    data = b"Secret password message"

    encrypted = PyCRContainer.encrypt_password(
        data,
        password="strong-password",
    )

    decrypted = PyCRContainer.decrypt(
        encrypted,
        password="strong-password",
    )

    assert decrypted == data


def test_asymmetric_container():

    private_key, public_key = RSAProvider.generate_keypair()

    data = b"Secret asymmetric message"

    encrypted = PyCRContainer.encrypt_asymmetric(
        data,
        public_key,
    )

    decrypted = PyCRContainer.decrypt(
        encrypted,
        private_key=private_key,
    )

    assert decrypted == data


@pytest.fixture(scope="module")
def rsa_keypair():
    return RSAProvider.generate_keypair()


def test_asymmetric_container_rejects_wrong_private_key(rsa_keypair):
    _, public_key = rsa_keypair
    wrong_private_key, _ = RSAProvider.generate_keypair()
    container = PyCRContainer.encrypt_asymmetric(b"Secret", public_key)

    with pytest.raises(DecryptionError):
        PyCRContainer.decrypt(container, private_key=wrong_private_key)


def test_wrong_password():

    encrypted = PyCRContainer.encrypt_password(
        b"Secret",
        password="correct-password",
    )

    with pytest.raises(DecryptionError):
        PyCRContainer.decrypt(
            encrypted,
            password="wrong-password",
        )


def test_tampered_container():

    key = AESGCMProvider.generate_key()

    encrypted = bytearray(
        PyCRContainer.encrypt_symmetric(
            b"Secret",
            key,
        )
    )

    encrypted[-1] ^= 1

    with pytest.raises(DecryptionError):
        PyCRContainer.decrypt(
            bytes(encrypted),
            key=key,
        )


def test_wrong_symmetric_key():

    encrypted = PyCRContainer.encrypt_symmetric(
        b"Secret",
        AESGCMProvider.generate_key(),
    )

    with pytest.raises(DecryptionError):
        PyCRContainer.decrypt(
            encrypted,
            key=AESGCMProvider.generate_key(),
        )


@pytest.mark.parametrize(
    ("container", "exception"),
    [
        (b"", InvalidContainerError),
        (b"NOPE" + b"\x01" + b"\x00" * 4 + b"{}" + b"\x00" * 16, InvalidContainerError),
        (b"PYCR" + b"\x02" + b"\x00" * 4 + b"{}" + b"\x00" * 16, UnsupportedVersionError),
        (b"PYCR" + b"\x01" + b"\x00" * 4 + b"{}" + b"\x00" * 16, InvalidContainerError),
        (b"PYCR" + struct.pack(">BI", 1, 1) + b"{}", InvalidContainerError),
    ],
)
def test_rejects_malformed_container_structure(container, exception):
    with pytest.raises(exception):
        PyCRContainer.decrypt(container, key=b"k" * 32)


def test_header_metadata_is_authenticated():
    key = AESGCMProvider.generate_key()
    container = bytearray(PyCRContainer.encrypt_symmetric(b"Secret", key))
    header_length = struct.unpack(">I", container[5:9])[0]
    header = container[9:9 + header_length]
    marker = b"application/octet-stream"
    marker_offset = header.find(marker)
    assert marker_offset >= 0

    container[9 + marker_offset] ^= 1

    with pytest.raises(DecryptionError):
        PyCRContainer.decrypt(bytes(container), key=key)


@pytest.mark.parametrize(
    ("field", "value", "exception"),
    [
        ("algorithm", "AES-128-GCM", UnsupportedAlgorithmError),
        ("mode", "unknown", UnsupportedAlgorithmError),
    ],
)
def test_rejects_unsupported_header_values(field, value, exception):
    key = AESGCMProvider.generate_key()
    container = PyCRContainer.encrypt_symmetric(b"Secret", key)
    changed = _rewrite_header(container, lambda header: header.update({field: value}))

    with pytest.raises(exception):
        PyCRContainer.decrypt(changed, key=key)


def test_rejects_unsupported_password_kdf_parameters():
    container = PyCRContainer.encrypt_password(b"Secret", "strong-password")
    changed = _rewrite_header(
        container,
        lambda header: header["kdf"].update({"time_cost": PyCRContainer.ARGON_TIME + 1}),
    )

    with pytest.raises(InvalidContainerError, match="KDF parameters"):
        PyCRContainer.decrypt(changed, password="strong-password")


def test_symmetric_container_rejects_invalid_key_length():
    with pytest.raises(ValueError, match="32-byte"):
        PyCRContainer.encrypt_symmetric(b"Secret", b"short")


def test_password_container_requires_password():
    with pytest.raises(ValueError, match="non-empty password"):
        PyCRContainer.encrypt_password(b"Secret", "")
