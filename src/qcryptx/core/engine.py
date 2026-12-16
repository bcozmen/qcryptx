from pathlib import Path

from qcryptx.core.interfaces import EncryptionMode
from qcryptx.core.options import EncryptionOptions
from qcryptx.core.exceptions import (
    InvalidConfigurationError,
    UnsupportedOperationError,
)

from qcryptx.handlers.text_handler import TextHandler
from qcryptx.handlers.file_handler import FileHandler
from qcryptx.handlers.streaming_handler import StreamingHandler


class EncryptionEngine:
    def encrypt_text(self, text: str, options: EncryptionOptions) -> bytes:
        options.validate()

        if options.streaming:
            raise UnsupportedOperationError("Streaming is only available for files.")

        return TextHandler.encrypt(
            text=text,
            method=options.mode.value,
            key=options.key,
            password=options.password,
            public_key=options.public_key,
        )

    def decrypt_text(self, encrypted: bytes, key=None, password=None, private_key=None) -> str:

        return TextHandler.decrypt(
            encrypted=encrypted,
            key=key,
            password=password,
            private_key=private_key,
        )

    def encrypt_file(self, input_path: str, output_path: str, options: EncryptionOptions) -> None:
        options.validate()

        if options.streaming:

            StreamingHandler.encrypt_file(
                input_path=input_path,
                output_path=output_path,
                key=options.key,
                password=options.password,
                chunk_size=options.chunk_size,
            )

        else:
            FileHandler.encrypt(
                input_path=input_path,
                output_path=output_path,
                method=options.mode.value,
                key=options.key,
                password=options.password,
                public_key=options.public_key,
            )

    def decrypt_file(self, input_path: str, output_path: str, key=None, password=None, private_key=None) -> None:
        input_file = Path(input_path)

        if not input_file.is_file():
            raise FileNotFoundError("Encrypted file not found.")

        # Identify the container format.
        with input_file.open("rb") as file:
            magic = file.read(4)

        if magic == b"PYCS":
            if private_key is not None:
                raise UnsupportedOperationError("Asymmetric streaming decryption is not implemented.")

            StreamingHandler.decrypt_file(
                input_path=input_path,
                output_path=output_path,
                key=key,
                password=password,
            )

        elif magic == b"PYCR":
            FileHandler.decrypt(
                input_path=input_path,
                output_path=output_path,
                key=key,
                password=password,
                private_key=private_key,
            )

        else:
            raise ValueError("Unrecognized encrypted file format.")
