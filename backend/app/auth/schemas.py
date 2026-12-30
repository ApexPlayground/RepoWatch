from dataclasses import dataclass
from uuid import UUID


@dataclass
class UserRecord:
    id: UUID
    username: str
    email: str | None
