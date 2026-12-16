import json
import os
import tempfile

from pathlib import Path


class KeyStorage:
    def __init__(self, vault_path: str = "key_vault"):
        self.root = Path(vault_path)
        self.keys_dir = self.root / "keys"
        self.metadata_dir = self.root / "metadata"

        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.metadata_dir.mkdir(parents=True, exist_ok=True)

    def _atomic_write(self, path: Path, data: bytes):
        fd, temporary_path = tempfile.mkstemp(dir=path.parent)

        try:
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary_path, path)

        except Exception:
            if os.path.exists(temporary_path):
                os.unlink(temporary_path)
            raise

    def save_key(self, key_id: str, data: bytes):
        self._atomic_write(self.keys_dir / f"{key_id}.key", data)

    def load_key(self, key_id: str) -> bytes:
        path = self.keys_dir / f"{key_id}.key"
        if not path.is_file():
            raise FileNotFoundError("Key not found.")

        return path.read_bytes()

    def save_metadata(self, metadata):
        data = json.dumps(metadata.to_dict(), indent=4).encode("utf-8")
        self._atomic_write(self.metadata_dir / f"{metadata.key_id}.json", data)

    def load_metadata(self, key_id: str):
        path = self.metadata_dir / f"{key_id}.json"
        if not path.is_file():
            raise FileNotFoundError("Key metadata not found.")

        from qcryptx.key_management.metadata import KeyMetadata

        data = json.loads(path.read_text(encoding="utf-8"))
        return KeyMetadata.from_dict(data)

    def list_metadata(self):
        from qcryptx.key_management.metadata import KeyMetadata
        results = []

        for path in self.metadata_dir.glob("*.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            results.append(KeyMetadata.from_dict(data))

        return results

    def delete_key(self, key_id: str):
        key_path = self.keys_dir / f"{key_id}.key"
        metadata_path = self.metadata_dir / f"{key_id}.json"

        key_path.unlink(missing_ok=True)
        metadata_path.unlink(missing_ok=True)
