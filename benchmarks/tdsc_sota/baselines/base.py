from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ProtectedPrompt:
    protected_text: str
    state: Any = None
    detected_entities: list[dict] = field(default_factory=list)
    processing_ms: float = 0.0
    restorable: bool = False
    metadata: dict = field(default_factory=dict)


class PrivacyBaseline(ABC):
    name: str
    provenance: str

    @abstractmethod
    def protect(self, text: str) -> ProtectedPrompt:
        raise NotImplementedError

    @abstractmethod
    def restore(
        self,
        response: str,
        state: Any,
    ) -> str:
        raise NotImplementedError
