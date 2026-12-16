from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from uuid import uuid4

@dataclass
class KeyMetadata:
    key_id: str
    algorithm: str
    key_type: str
    created_at: str
    description: str = ""

    @classmethod
    def create(cls, algorithm: str, key_type: str, description: str = ""):
        return cls(
            key_id=str(uuid4()),
            algorithm=algorithm,
            key_type=key_type,
            created_at=datetime.now(timezone.utc).isoformat(),
            description=description,
        )

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        return cls(**data)
