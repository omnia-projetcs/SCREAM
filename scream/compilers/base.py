"""Base interface for WAF rule compilers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from scream.models import Signature


class WafCompiler(ABC):
    """Abstract compiler translating canonical SCREAM signatures into native WAF rules."""

    vendor: str
    display_name: str
    file_extension: str

    @abstractmethod
    def compile(self, signature: Signature, priority: int = 10) -> Any:
        """Compile a single signature into a native vendor structure or string."""

    @abstractmethod
    def render(self, signature: Signature, priority: int = 10) -> str:
        """Render a single signature into formatted text (JSON or native syntax)."""

    @abstractmethod
    def render_bundle(self, signatures: list[Signature]) -> str:
        """Render a complete ruleset bundle for all signatures."""
