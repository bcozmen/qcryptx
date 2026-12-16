from crypto.formats.container import PyCRContainer


class TextHandler:
    @staticmethod
    def encrypt(text: str, method: str, key=None, password=None, public_key=None) -> bytes:
        """
        Encrypt a text string.

        Returns a serialized PYCR container.
        """
        if not isinstance(text, str):
            raise TypeError("Input must be a string.")

        data = text.encode("utf-8")

        if method == "symmetric":
            return PyCRContainer.encrypt_symmetric(data, key, content_type="text/plain; charset=utf-8")

        elif method == "password":
            return PyCRContainer.encrypt_password(data, password, content_type="text/plain; charset=utf-8")

        elif method == "asymmetric":
            return PyCRContainer.encrypt_asymmetric(data, public_key, content_type="text/plain; charset=utf-8")

        else:
            raise ValueError(f"Unsupported encryption method: {method}")

    @staticmethod
    def decrypt(encrypted: bytes, key=None, password=None, private_key=None) -> str:
        """
        Decrypt a PYCR container into a text string.
        """
        data = PyCRContainer.decrypt(encrypted, key=key, password=password, private_key=private_key)

        try:
            return data.decode("utf-8")

        except UnicodeDecodeError as exc:
            raise ValueError("Decrypted content is not valid UTF-8 text.") from exc
