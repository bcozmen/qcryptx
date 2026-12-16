from qcryptx.core.engine import EncryptionEngine
from qcryptx.core.interfaces import EncryptionMode
from qcryptx.core.options import EncryptionOptions


class PyCrypt:
    def __init__(self):
        self.engine = EncryptionEngine()

    @staticmethod
    def _parse_mode(method):
        try:
            return EncryptionMode(method)
        except ValueError as exc:
            raise ValueError(f"Unsupported encryption method: {method}") from exc

    def encrypt_text(
        self,
        text: str,
        method="password",
        key=None,
        password=None,
        public_key=None,
    ) -> bytes:
        options = EncryptionOptions(
            mode=self._parse_mode(method),
            key=key,
            password=password,
            public_key=public_key,
        )
        return self.engine.encrypt_text(text, options)

    def decrypt_text(
        self,
        encrypted: bytes,
        key=None,
        password=None,
        private_key=None,
    ) -> str:
        return self.engine.decrypt_text(
            encrypted,
            key=key,
            password=password,
            private_key=private_key,
        )

    def encrypt_file(
        self,
        input_path,
        output_path=None,
        method="password",
        key=None,
        password=None,
        public_key=None,
        streaming=False,
        chunk_size=1024 * 1024,
    ):
        if output_path is None:
            extension = ".pycs" if streaming else ".pycr"
            output_path = str(input_path) + extension

        options = EncryptionOptions(
            mode=self._parse_mode(method),
            key=key,
            password=password,
            public_key=public_key,
            streaming=streaming,
            chunk_size=chunk_size,
        )
        return self.engine.encrypt_file(input_path, output_path, options)

    def decrypt_file(
        self,
        input_path,
        output_path,
        key=None,
        password=None,
        private_key=None,
    ):
        return self.engine.decrypt_file(
            input_path,
            output_path,
            key=key,
            password=password,
            private_key=private_key,
        )