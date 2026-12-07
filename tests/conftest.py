import json
from collections.abc import Callable
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMAS = FIXTURES / "schemas"
CYCLONEDX_SCHEMA_FILES = ("bom-1.5.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")


@pytest.fixture
def read_fixture() -> Callable[[str], str]:
    """Return a function that reads a file from tests/fixtures by relative path."""

    def read(relative_path: str) -> str:
        return (FIXTURES / relative_path).read_text(encoding="utf-8")

    return read


@pytest.fixture(scope="session")
def cyclonedx_validator() -> Draft7Validator:
    """Validator for the official CycloneDX 1.5 schema, with no network access.

    Each schema is registered under its `$id`, so the relative `$ref`s in
    bom-1.5.schema.json (to the SPDX and JSF schemas) resolve to the local copies.
    """
    schemas = {
        name: json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        for name in CYCLONEDX_SCHEMA_FILES
    }
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values()
    )
    return Draft7Validator(
        schemas["bom-1.5.schema.json"],
        registry=registry,
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )
