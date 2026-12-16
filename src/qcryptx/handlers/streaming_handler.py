import os
import json
import base64
import secrets
import struct
import tempfile

from pathlib import Path

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


from qcryptx.formats.stream_format import (
    MAGIC,
    VERSION,
    PREFIX_FORMAT,
    PREFIX_SIZE,
    CHUNK_RECORD,
    FINAL_RECORD,
    CHUNK_HEADER_FORMAT,
    CHUNK_HEADER_SIZE,
    FINAL_HEADER_FORMAT,
    FINAL_HEADER_SIZE,
    encode_header,
    decode_header,
    encode_prefix,
    read_exact,
)


class StreamingHandler:
    DEFAULT_CHUNK_SIZE = 1024 * 1024
    MAX_CHUNK_SIZE = 16 * 1024 * 1024
    MAX_HEADER_SIZE = 65536

    KEY_SIZE = 32
    NONCE_PREFIX_SIZE = 8
    TAG_SIZE = 16

    MAX_CHUNKS = (2 ** 32) - 1

    ARGON_TIME = 3
    ARGON_MEMORY = 65536
    ARGON_PARALLELISM = 4

    @classmethod
    def _derive_key(cls, password, salt):
        if not isinstance(password, str) or not password:
            raise ValueError("A non-empty password is required.")

        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=cls.ARGON_TIME,
            memory_cost=cls.ARGON_MEMORY,
            parallelism=cls.ARGON_PARALLELISM,
            hash_len=cls.KEY_SIZE,
            type=Type.ID,
        )

    @staticmethod
    def _nonce(prefix, counter):
        if not 0 <= counter < 2 ** 32:
            raise ValueError("Nonce counter exhausted.")

        return prefix + struct.pack(">I", counter)

    @staticmethod
    def _atomic_output(output_path, callback):
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_path = tempfile.mkstemp(dir=destination.parent, prefix=".qcryptx-stream-")

        try:
            with os.fdopen(fd, "wb") as output:
                callback(output)
                output.flush()
                os.fsync(output.fileno())

            # Do not overwrite an existing destination.
            os.link(temporary_path, destination)

        finally:
            if os.path.exists(temporary_path):
                os.unlink(temporary_path)

    @classmethod
    def encrypt_file(cls, input_path, output_path, key=None, password=None, chunk_size=DEFAULT_CHUNK_SIZE):
        """
        Encrypt a file using authenticated AES-GCM chunks.

        Supply either a 32-byte AES key or a password.
        """
        if not 1 <= chunk_size <= cls.MAX_CHUNK_SIZE:
            raise ValueError("Invalid chunk size.")

        if (key is None) == (password is None):
            raise ValueError("Provide exactly one of key or password.")

        if key is not None and len(key) != cls.KEY_SIZE:
            raise ValueError("Expected a 32-byte AES key.")

        input_path = Path(input_path)

        if not input_path.is_file():
            raise FileNotFoundError("Input file not found.")

        # Create independent per-file nonce space.
        nonce_prefix = secrets.token_bytes(cls.NONCE_PREFIX_SIZE)

        if password is not None:
            salt = secrets.token_bytes(16)
            aes_key = cls._derive_key(password, salt)

            mode = "password"

            kdf = {
                "algorithm": "Argon2id",
                "salt": base64.b64encode(salt).decode("ascii"),
                "time_cost": cls.ARGON_TIME,
                "memory_cost": cls.ARGON_MEMORY,
                "parallelism": cls.ARGON_PARALLELISM,
            }

        else:
            aes_key = key
            mode = "symmetric"
            kdf = None

        file_id = secrets.token_bytes(16)
        aes_key = cls._derive_file_key(aes_key, file_id)

        header = {
            "format": "PYCS",
            "version": VERSION,
            "algorithm": "AES-256-GCM",
            "mode": mode,
            "chunk_size": chunk_size,
            "nonce_prefix": base64.b64encode(
                nonce_prefix
            ).decode("ascii"),
            "kdf": kdf,
            "file_id": file_id.hex(),
        }

        header_bytes = encode_header(header)

        if len(header_bytes) > cls.MAX_HEADER_SIZE:
            raise ValueError("Header too large.")

        prefix = encode_prefix(header_bytes)

        # Authenticate the complete fixed container prefix and header.
        base_aad = prefix + header_bytes

        aes = AESGCM(aes_key)

        def write_stream(output):
            output.write(prefix)
            output.write(header_bytes)

            chunk_index = 0
            total_length = 0

            with input_path.open("rb") as source:
                while True:
                    plaintext = source.read(chunk_size)

                    if not plaintext:
                        break

                    if chunk_index >= cls.MAX_CHUNKS:
                        raise ValueError("Maximum chunk count exceeded.")

                    nonce = cls._nonce(nonce_prefix, chunk_index)

                    record_header = struct.pack(CHUNK_HEADER_FORMAT, CHUNK_RECORD, chunk_index, len(plaintext))

                    ciphertext = aes.encrypt(nonce, plaintext, base_aad + record_header)

                    output.write(record_header)
                    output.write(ciphertext)

                    total_length += len(plaintext)
                    chunk_index += 1

            # Authenticate the final chunk count and total length.
            final_header = struct.pack(FINAL_HEADER_FORMAT, FINAL_RECORD, chunk_index, total_length)
            final_nonce = cls._nonce(nonce_prefix, chunk_index)
            final_tag = aes.encrypt(final_nonce, b"", base_aad + final_header)

            output.write(final_header)
            output.write(final_tag)

        cls._atomic_output(output_path, write_stream)

    @classmethod
    def decrypt_file(cls, input_path, output_path, key=None, password=None):
        """
        Decrypt a PYCS streaming container.

        Output is published only after every chunk and the
        final record have been authenticated.
        """
        if (key is None) == (password is None):
            raise ValueError("Provide exactly one of key or password.")

        if key is not None and len(key) != cls.KEY_SIZE:
            raise ValueError("Expected a 32-byte AES key.")

        input_path = Path(input_path)

        if not input_path.is_file():
            raise FileNotFoundError("Encrypted file not found.")

        def decrypt_stream(output):
            with input_path.open("rb") as source:
                raw_prefix = read_exact(source, PREFIX_SIZE)
                magic, version, header_length = struct.unpack(PREFIX_FORMAT, raw_prefix)

                if magic != MAGIC:
                    raise ValueError("Invalid PYCS signature.")

                if version != VERSION:
                    raise ValueError("Unsupported PYCS version.")

                if not 1 <= header_length <= cls.MAX_HEADER_SIZE:
                    raise ValueError("Invalid header length.")

                header_bytes = read_exact(source, header_length)

                try:
                    header = decode_header(header_bytes)
                except Exception as exc:
                    raise ValueError("Invalid header.") from exc

                if (
                    header.get("format") != "PYCS"
                    or header.get("version") != VERSION
                    or header.get("algorithm") != "AES-256-GCM"
                ):
                    raise ValueError("Unsupported stream format.")

                chunk_size = header.get("chunk_size")

                if (
                    type(chunk_size) is not int
                    or not 1 <= chunk_size <= cls.MAX_CHUNK_SIZE
                ):
                    raise ValueError("Invalid chunk size.")

                try:
                    nonce_prefix = base64.b64decode(header["nonce_prefix"], validate=True)
                except Exception as exc:
                    raise ValueError("Invalid nonce prefix.") from exc

                if len(nonce_prefix) != cls.NONCE_PREFIX_SIZE:
                    raise ValueError("Invalid nonce prefix length.")

                mode = header.get("mode")

                if mode == "symmetric":
                    if password is not None or key is None:
                        raise ValueError("Symmetric key required.")

                    aes_key = key

                    if header.get("kdf") is not None:
                        raise ValueError("Unexpected KDF parameters.")

                elif mode == "password":
                    if password is None or key is not None:
                        raise ValueError("Password required.")

                    kdf = header.get("kdf")

                    if not isinstance(kdf, dict):
                        raise ValueError("Missing KDF parameters.")

                    if (
                        kdf.get("algorithm") != "Argon2id"
                        or kdf.get("time_cost") != cls.ARGON_TIME
                        or kdf.get("memory_cost") != cls.ARGON_MEMORY
                        or kdf.get("parallelism") != cls.ARGON_PARALLELISM
                    ):
                        raise ValueError("Unsupported KDF parameters.")

                    salt = base64.b64decode(kdf["salt"], validate=True)

                    if len(salt) != 16:
                        raise ValueError("Invalid salt.")

                    aes_key = cls._derive_key(password, salt)

                else:
                    raise ValueError("Unsupported encryption mode.")

                try:
                    file_id = bytes.fromhex(header["file_id"])
                except (ValueError, KeyError, TypeError) as exc:
                    raise ValueError("Invalid file identifier.") from exc

                if len(file_id) != 16:
                    raise ValueError("Invalid file identifier length.")

                aes_key = cls._derive_file_key(aes_key, file_id)

                base_aad = raw_prefix + header_bytes

                aes = AESGCM(aes_key)

                expected_index = 0
                total_length = 0
                short_chunk_seen = False

                while True:
                    record_type = read_exact(source, 1)[0]

                    if record_type == CHUNK_RECORD:
                        if short_chunk_seen:
                            raise ValueError("Chunk follows a short final chunk.")

                        if expected_index >= cls.MAX_CHUNKS:
                            raise ValueError("Too many chunks.")

                        remaining_header = read_exact(source, CHUNK_HEADER_SIZE - 1)

                        record_header = (bytes([record_type]) + remaining_header)

                        _, index, plaintext_length = struct.unpack(CHUNK_HEADER_FORMAT, record_header)

                        if index != expected_index:
                            raise ValueError("Invalid chunk ordering.")

                        if not 1 <= plaintext_length <= chunk_size:
                            raise ValueError("Invalid chunk length.")

                        if plaintext_length < chunk_size:
                            short_chunk_seen = True

                        ciphertext = read_exact(source, plaintext_length + cls.TAG_SIZE)
                        nonce = cls._nonce(nonce_prefix, index)

                        plaintext = aes.decrypt(nonce, ciphertext, base_aad + record_header)

                        output.write(plaintext)

                        total_length += len(plaintext)
                        expected_index += 1

                    elif record_type == FINAL_RECORD:
                        remaining_header = read_exact(source, FINAL_HEADER_SIZE - 1)

                        final_header = (bytes([record_type]) + remaining_header)

                        _, declared_count, declared_length = struct.unpack(FINAL_HEADER_FORMAT, final_header)

                        final_tag = read_exact(source, cls.TAG_SIZE)

                        if (declared_count != expected_index or declared_length != total_length):
                            raise ValueError("Invalid final record.")

                        final_nonce = cls._nonce(nonce_prefix, expected_index)

                        # Verify final authentication record.
                        aes.decrypt(final_nonce,final_tag, base_aad + final_header )

                        if source.read(1):
                            raise ValueError("Unexpected trailing data.")
                        break

                    else:
                        raise ValueError("Unknown record type.")

        cls._atomic_output(output_path, decrypt_stream)
        
    @staticmethod
    def _derive_file_key(master_key: bytes, file_id: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=file_id,
            info=b"PYCS-v1",
        ).derive(master_key)

