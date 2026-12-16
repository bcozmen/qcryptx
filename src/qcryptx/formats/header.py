import base64
import json


class ContainerHeader:

    @staticmethod
    def encode(data: dict) -> bytes:
        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

    @staticmethod
    def decode(data: bytes) -> dict:
        def reject_duplicates(pairs):
            result = {}

            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate JSON key.")

                result[key] = value

            return result

        result = json.loads(data.decode("utf-8"), object_pairs_hook=reject_duplicates)

        if not isinstance(result, dict):
            raise ValueError("Header must be a JSON object.")

        return result

    @staticmethod
    def encode_bytes(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    @staticmethod
    def decode_bytes(data: str) -> bytes:
        if not isinstance(data, str):
            raise ValueError("Expected Base64 string.")

        return base64.b64decode(data, validate=True)
