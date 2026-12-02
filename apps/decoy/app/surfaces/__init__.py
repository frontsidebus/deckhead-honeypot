"""One module per surface. A surface is an ASGI app plus its stack headers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .docker import Docker
from .generic import Generic
from .llm import Llm
from .mcp import Mcp
from .web import Web

if TYPE_CHECKING:
    from ..core import Decoy, Surface


def build_surfaces(decoy: Decoy) -> dict[str, Surface]:
    return {
        "web": Web(decoy),
        "llm": Llm(decoy),
        "mcp": Mcp(decoy),
        "docker": Docker(decoy),
        "generic": Generic(decoy),
    }
