import json
import struct

import pytest
from cryptography.exceptions import InvalidTag

from qcryptx.formats.stream_format import CHUNK_HEADER_SIZE, PREFIX_FORMAT
from qcryptx.handlers.streaming_handler import StreamingHandler


def _get_header(container_bytes):
    _, _, header_length = struct.unpack(PREFIX_FORMAT, container_bytes[:9])
    return json.loads(container_bytes[9:9 + header_length])


def _replace_header(container_bytes, header):
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    prefix = struct.pack(PREFIX_FORMAT, b"PYCS", 1, len(header_bytes))
    old_header_length = struct.unpack(PREFIX_FORMAT, container_bytes[:9])[2]
    return prefix + header_bytes + container_bytes[9 + old_header_length:]


def test_symmetric_stream_round_trip_and_per_file_key(tmp_path):
    source = tmp_path / "source.bin"
    first_encrypted = tmp_path / "first.pycs"
    second_encrypted = tmp_path / "second.pycs"
    first_decrypted = tmp_path / "first.out"
    second_decrypted = tmp_path / "second.out"
    key = b"k" * StreamingHandler.KEY_SIZE
    content = b"streamed content across multiple chunks"
    source.write_bytes(content)

    StreamingHandler.encrypt_file(str(source), str(first_encrypted), key=key, chunk_size=7)
    StreamingHandler.encrypt_file(str(source), str(second_encrypted), key=key, chunk_size=7)

    first_id = _get_header(first_encrypted.read_bytes())["file_id"]
    second_id = _get_header(second_encrypted.read_bytes())["file_id"]
    assert len(bytes.fromhex(first_id)) == 16
    assert first_id != second_id

    StreamingHandler.decrypt_file(str(first_encrypted), str(first_decrypted), key=key)
    StreamingHandler.decrypt_file(str(second_encrypted), str(second_decrypted), key=key)
    assert first_decrypted.read_bytes() == content
    assert second_decrypted.read_bytes() == content


def test_password_stream_round_trip(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"
    content = b"password-protected stream"
    source.write_bytes(content)

    StreamingHandler.encrypt_file(str(source), str(encrypted), password="test-password", chunk_size=5)
    StreamingHandler.decrypt_file(str(encrypted), str(decrypted), password="test-password")

    assert decrypted.read_bytes() == content


@pytest.mark.parametrize("file_id", ["not-hex", "00" * 15])
def test_decrypt_rejects_invalid_file_identifier(tmp_path, file_id):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    output = tmp_path / "output.bin"
    source.write_bytes(b"authenticated data")
    key = b"k" * StreamingHandler.KEY_SIZE
    StreamingHandler.encrypt_file(str(source), str(encrypted), key=key)

    container = encrypted.read_bytes()
    header = _get_header(container)
    header["file_id"] = file_id
    encrypted.write_bytes(_replace_header(container, header))

    expected_message = "identifier length" if file_id == "00" * 15 else "Invalid file identifier"
    with pytest.raises(ValueError, match=expected_message):
        StreamingHandler.decrypt_file(str(encrypted), str(output), key=key)

    assert not output.exists()


def test_decrypt_rejects_changed_file_identifier(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    output = tmp_path / "output.bin"
    source.write_bytes(b"authenticated data")
    key = b"k" * StreamingHandler.KEY_SIZE
    StreamingHandler.encrypt_file(str(source), str(encrypted), key=key)

    container = encrypted.read_bytes()
    header = _get_header(container)
    header["file_id"] = (b"\xff" * 16).hex()
    encrypted.write_bytes(_replace_header(container, header))

    with pytest.raises(InvalidTag):
        StreamingHandler.decrypt_file(str(encrypted), str(output), key=key)

    assert not output.exists()


def test_file_key_derivation_is_stable_and_file_specific():
    master_key = b"m" * StreamingHandler.KEY_SIZE
    file_id = b"a" * 16

    derived = StreamingHandler._derive_file_key(master_key, file_id)

    assert len(derived) == StreamingHandler.KEY_SIZE
    assert derived == StreamingHandler._derive_file_key(master_key, file_id)
    assert derived != StreamingHandler._derive_file_key(master_key, b"b" * 16)


@pytest.mark.parametrize("content", [b"", b"12345678", b"1234567890123456", b"12345678901234567"])
def test_symmetric_stream_chunk_boundaries(tmp_path, content):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"
    source.write_bytes(content)
    key = b"k" * StreamingHandler.KEY_SIZE

    StreamingHandler.encrypt_file(str(source), str(encrypted), key=key, chunk_size=8)
    StreamingHandler.decrypt_file(str(encrypted), str(decrypted), key=key)

    assert decrypted.read_bytes() == content


@pytest.mark.parametrize(
    ("chunk_size", "key", "password"),
    [
        (0, b"k" * 32, None),
        (StreamingHandler.MAX_CHUNK_SIZE + 1, b"k" * 32, None),
        (1, None, None),
        (1, b"k" * 32, "password"),
        (1, b"short", None),
    ],
)
def test_encrypt_rejects_invalid_options(tmp_path, chunk_size, key, password):
    source = tmp_path / "source.bin"
    output = tmp_path / "output.pycs"
    source.write_bytes(b"data")

    with pytest.raises(ValueError):
        StreamingHandler.encrypt_file(
            str(source), str(output), key=key, password=password, chunk_size=chunk_size
        )

    assert not output.exists()


@pytest.mark.parametrize(
    ("key", "password"),
    [
        (None, None),
        (b"k" * 32, "password"),
        (b"short", None),
    ],
)
def test_decrypt_rejects_invalid_options(tmp_path, key, password):
    with pytest.raises(ValueError):
        StreamingHandler.decrypt_file(str(tmp_path / "missing.pycs"), str(tmp_path / "output"), key, password)


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_missing_input_file_is_rejected(tmp_path, operation):
    missing = tmp_path / "missing"
    output = tmp_path / "output"
    key = b"k" * StreamingHandler.KEY_SIZE

    with pytest.raises(FileNotFoundError):
        if operation == "encrypt":
            StreamingHandler.encrypt_file(str(missing), str(output), key=key)
        else:
            StreamingHandler.decrypt_file(str(missing), str(output), key=key)

    assert not output.exists()


def test_wrong_symmetric_key_does_not_publish_partial_output(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    output = tmp_path / "output.bin"
    source.write_bytes(b"this data spans several chunks")
    StreamingHandler.encrypt_file(str(source), str(encrypted), key=b"a" * 32, chunk_size=4)

    with pytest.raises(InvalidTag):
        StreamingHandler.decrypt_file(str(encrypted), str(output), key=b"b" * 32)

    assert not output.exists()
    assert not list(tmp_path.glob(".qcryptx-stream-*"))


def test_wrong_password_does_not_publish_output(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    output = tmp_path / "output.bin"
    source.write_bytes(b"secret")
    StreamingHandler.encrypt_file(str(source), str(encrypted), password="correct-password")

    with pytest.raises(InvalidTag):
        StreamingHandler.decrypt_file(str(encrypted), str(output), password="wrong-password")

    assert not output.exists()


@pytest.mark.parametrize("mutation", ["chunk", "final_tag", "truncate", "trailing_data"])
def test_decrypt_rejects_corrupted_or_incomplete_stream(tmp_path, mutation):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    output = tmp_path / "output.bin"
    source.write_bytes(b"stream payload")
    key = b"k" * StreamingHandler.KEY_SIZE
    StreamingHandler.encrypt_file(str(source), str(encrypted), key=key, chunk_size=5)
    data = bytearray(encrypted.read_bytes())

    if mutation == "chunk":
        header_length = struct.unpack(PREFIX_FORMAT, data[:9])[2]
        first_chunk_data = 9 + header_length + CHUNK_HEADER_SIZE
        data[first_chunk_data] ^= 1
        expected = InvalidTag
    elif mutation == "final_tag":
        data[-1] ^= 1
        expected = InvalidTag
    elif mutation == "truncate":
        del data[-1]
        expected = EOFError
    else:
        data.extend(b"unexpected trailing bytes")
        expected = ValueError

    encrypted.write_bytes(data)

    with pytest.raises(expected):
        StreamingHandler.decrypt_file(str(encrypted), str(output), key=key)

    assert not output.exists()
    assert not list(tmp_path.glob(".qcryptx-stream-*"))


def test_decrypt_rejects_out_of_order_chunks(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    output = tmp_path / "output.bin"
    source.write_bytes(b"two chunks")
    key = b"k" * StreamingHandler.KEY_SIZE
    StreamingHandler.encrypt_file(str(source), str(encrypted), key=key, chunk_size=5)
    data = bytearray(encrypted.read_bytes())
    header_length = struct.unpack(PREFIX_FORMAT, data[:9])[2]
    index_start = 9 + header_length + 1
    data[index_start:index_start + 8] = struct.pack(">Q", 1)
    encrypted.write_bytes(data)

    with pytest.raises(ValueError, match="chunk ordering"):
        StreamingHandler.decrypt_file(str(encrypted), str(output), key=key)

    assert not output.exists()


def test_encrypt_and_decrypt_do_not_overwrite_existing_files(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.pycs"
    decrypted = tmp_path / "decrypted.bin"
    source.write_bytes(b"payload")
    key = b"k" * StreamingHandler.KEY_SIZE
    encrypted.write_bytes(b"preserve encrypted destination")

    with pytest.raises(FileExistsError):
        StreamingHandler.encrypt_file(str(source), str(encrypted), key=key)

    assert encrypted.read_bytes() == b"preserve encrypted destination"
    encrypted.unlink()
    StreamingHandler.encrypt_file(str(source), str(encrypted), key=key)
    decrypted.write_bytes(b"preserve decrypted destination")

    with pytest.raises(FileExistsError):
        StreamingHandler.decrypt_file(str(encrypted), str(decrypted), key=key)

    assert decrypted.read_bytes() == b"preserve decrypted destination"
