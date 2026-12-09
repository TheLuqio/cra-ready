"""Build and validate CycloneDX 1.5 SBOMs. Pure: see docs/decisions.md D3 and D4.

Validation reads the official schemas shipped inside the package; it uses no network.
"""

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from functools import cache
from importlib.resources import files
from typing import Any
from uuid import UUID

from jsonschema import Draft7Validator, ValidationError
from referencing import Registry, Resource

from craready.config import CYCLONEDX_SPEC_VERSION, TOOL_NAME, TOOL_VERSION
from craready.models import Component, Ecosystem

_MAIN_SCHEMA = "bom-1.5.schema.json"
_REFERENCED_SCHEMAS = ("spdx.schema.json", "jsf-0.82.schema.json")


def build_sbom(
    components: Iterable[Component],
    project_name: str,
    serial_number: UUID,
    timestamp: datetime,
) -> dict[str, Any]:
    """Return a CycloneDX 1.5 SBOM as a JSON-ready dict.

    `timestamp` must be timezone-aware. Components with the same purl appear once.
    """
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": serial_number.urn,
        "version": 1,
        "metadata": _metadata(project_name, timestamp),
        "components": [_component_entry(c) for c in _unique_by_purl(components)],
    }


def _metadata(project_name: str, timestamp: datetime) -> dict[str, Any]:
    if timestamp.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    utc_time = timestamp.astimezone(UTC).replace(microsecond=0)
    return {
        "timestamp": utc_time.isoformat().replace("+00:00", "Z"),
        "tools": {
            "components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]
        },
        "component": {"type": "application", "name": project_name},
    }


def _component_entry(component: Component) -> dict[str, Any]:
    entry: dict[str, Any] = {"type": "library", "bom-ref": component.purl}

    # CycloneDX puts an npm scope in `group`: "@babel/core" -> group "@babel", name "core".
    if component.ecosystem is Ecosystem.NPM and component.name.startswith("@"):
        entry["group"], entry["name"] = component.name.split("/", 1)
    else:
        entry["name"] = component.name

    if component.version is not None:
        entry["version"] = component.version
    entry["purl"] = component.purl
    return entry


def _unique_by_purl(components: Iterable[Component]) -> list[Component]:
    """Drop repeats, keeping the first: `bom-ref` values must be unique within an SBOM."""
    seen: dict[str, Component] = {}
    for component in components:
        seen.setdefault(component.purl, component)
    return list(seen.values())


def validate_sbom(sbom: dict[str, Any]) -> tuple[str, ...]:
    """Check `sbom` against the official CycloneDX 1.5 schema.

    Returns one readable message per problem, sorted by location; empty means valid.
    """
    errors = sorted(_validator().iter_errors(sbom), key=_location)
    return tuple(f"{_location(error)}: {error.message}" for error in errors)


def _location(error: ValidationError) -> str:
    return "/".join(str(part) for part in error.absolute_path) or "(document)"


@cache
def _validator() -> Draft7Validator:
    """Load the schemas once. Each is registered under its `$id`, so the relative `$ref`s
    in the main schema (to the SPDX and JSF schemas) resolve to the shipped copies."""
    schemas = {name: _load_schema(name) for name in (_MAIN_SCHEMA, *_REFERENCED_SCHEMAS)}
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values()
    )
    return Draft7Validator(
        schemas[_MAIN_SCHEMA], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER
    )


def _load_schema(name: str) -> dict[str, Any]:
    return json.loads(files("craready").joinpath("schemas", name).read_text(encoding="utf-8"))
