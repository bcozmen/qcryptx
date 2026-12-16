import os
import tempfile

from pathlib import Path

from qcryptx.formats.container import PyCRContainer


class FileHandler:
    MAX_FILE_SIZE = 64 * 1024 * 1024  # 64 MB

    @classmethod
    def _read_file(cls, path: str) -> bytes:
        file_path = Path(path)

        if not file_path.is_file():
            raise FileNotFoundError("Input file not found.")

        size = file_path.stat().st_size

        if size > cls.MAX_FILE_SIZE:
            raise ValueError("File exceeds the current 64 MB limit. Streaming encryption is not implemented yet.")

        with file_path.open("rb") as file:
            data = file.read(cls.MAX_FILE_SIZE + 1)

        if len(data) > cls.MAX_FILE_SIZE:
            raise ValueError("File exceeds maximum supported size.")

        return data

    @staticmethod
    def _write_atomic(path: str, data: bytes):
        destination = Path(path)

        destination.parent.mkdir(parents=True, exist_ok=True)

        fd, temporary_path = tempfile.mkstemp(dir=destination.parent, prefix=".qcryptx-")

        try:
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())

            # Atomically publish without overwriting an existing file.
            os.link(temporary_path, destination)

        finally:
            if os.path.exists(temporary_path):
                os.unlink(temporary_path)

    @classmethod
    def encrypt(cls, input_path: str, output_path: str, method: str, key=None, password=None, public_key=None):
        data = cls._read_file(input_path)

        if method == "symmetric":
            encrypted = PyCRContainer.encrypt_symmetric(data, key)

        elif method == "password":
            encrypted = PyCRContainer.encrypt_password(data, password)

        elif method == "asymmetric":
            encrypted = PyCRContainer.encrypt_asymmetric(data, public_key)

        else:
            raise ValueError(f"Unsupported encryption method: {method}")

        cls._write_atomic(output_path, encrypted)

    @classmethod
    def decrypt(cls, input_path: str, output_path: str, key=None, password=None, private_key=None):
        encrypted = cls._read_file(input_path)

        # Decrypt and authenticate completely before writing output.
        decrypted = PyCRContainer.decrypt(encrypted, key=key, password=password, private_key=private_key)
        cls._write_atomic(output_path, decrypted)
