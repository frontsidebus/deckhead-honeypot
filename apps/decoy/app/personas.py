"""Content skins selected by the PERSONA environment variable.

A persona only changes names and branding strings. Routes, bait placements
and event fields are identical across personas, so detections never depend on
which skin a sensor wears.

Every name here is invented. Host names use the reserved `.internal` TLD so
that nothing a reader finds can point at a real third party.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Persona:
    key: str
    company: str
    portal: str  # product name shown in the UI
    slug: str  # short identifier used in repo, database and service names
    domain: str  # must end in .internal
    server_header: str  # Server header of the web surface
    powered_by: str  # X-Powered-By header of the web surface ("" to omit)
    accent: str  # CSS colour of the login page
    projects: tuple[str, ...]
    services: tuple[str, ...]


PERSONAS: dict[str, Persona] = {
    "default": Persona(
        key="default",
        company="Farrowdale Supply Cooperative",
        portal="Farrowdale Ops Portal",
        slug="opsportal",
        domain="farrowdale.internal",
        server_header="Apache/2.4.58 (Ubuntu)",
        powered_by="Express",
        accent="#2f5d8a",
        projects=("warehouse-sync", "route-planner", "invoice-export"),
        services=("opsportal-api", "opsportal-worker", "postgres"),
    ),
    "labs": Persona(
        key="labs",
        company="Quillmere Data Labs",
        portal="Quillmere Console",
        slug="qconsole",
        domain="quillmere.internal",
        server_header="nginx/1.24.0 (Ubuntu)",
        powered_by="",
        accent="#3b6b4f",
        projects=("ingest-pipeline", "labelling-sync", "eval-harness"),
        services=("qconsole-api", "qconsole-jobs", "postgres"),
    ),
}


def get(key: str) -> Persona:
    """Unknown keys fall back to `default` rather than failing a sensor boot."""
    return PERSONAS.get(key, PERSONAS["default"])
