import copy
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest
from jsonschema import Draft7Validator

from craready.models import Component, Ecosystem
from craready.parsers.npm_lock import parse_package_lock
from craready.parsers.requirements_txt import parse_requirements
from craready.sbom import build_sbom

ReadFixture = Callable[[str], str]

SERIAL = UUID("3e671687-395b-41f5-a30f-a58921a69b79")
TIMESTAMP = datetime(2026, 12, 7, 21, 30, 0, tzinfo=UTC)


def sbom_for(components: list[Component]) -> dict:
    return build_sbom(components, "demo", SERIAL, TIMESTAMP)


# --- Exact output ---


def test_exact_document_for_one_component() -> None:
    requests = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)

    assert sbom_for([requests]) == {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-07T21:30:00Z",
            "tools": {
                "components": [{"type": "application", "name": "craready", "version": "0.1.0"}]
            },
            "component": {"type": "application", "name": "demo"},
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:pypi/requests@2.31.0",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
            }
        ],
    }


def test_same_input_gives_same_output() -> None:
    components = [Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True)]

    assert sbom_for(components) == sbom_for(components)


def test_scoped_npm_package_uses_group() -> None:
    babel = Component("@babel/core", "7.24.0", Ecosystem.NPM, is_direct=True)
    entry = sbom_for([babel])["components"][0]

    assert entry["group"] == "@babel"
    assert entry["name"] == "core"
    assert entry["purl"] == "pkg:npm/%40babel/core@7.24.0"


def test_unpinned_component_has_no_version() -> None:
    flask = Component("flask", None, Ecosystem.PYPI, is_direct=True)
    entry = sbom_for([flask])["components"][0]

    assert "version" not in entry
    assert entry["purl"] == "pkg:pypi/flask"


def test_duplicate_purls_appear_once() -> None:
    direct = Component("ms", "2.1.3", Ecosystem.NPM, is_direct=True)
    transitive = Component("ms", "2.1.3", Ecosystem.NPM, is_direct=False)

    assert len(sbom_for([direct, transitive])["components"]) == 1


def test_timestamp_is_converted_to_utc() -> None:
    berlin = timezone(timedelta(hours=1))
    local_time = datetime(2026, 12, 7, 22, 30, 0, 123456, tzinfo=berlin)

    sbom = build_sbom([], "demo", SERIAL, local_time)

    assert sbom["metadata"]["timestamp"] == "2026-12-07T21:30:00Z"


def test_naive_timestamp_is_rejected() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        build_sbom([], "demo", SERIAL, datetime(2026, 12, 7, 21, 30))


# --- Validation against the official CycloneDX 1.5 schema ---


def test_python_sbom_is_valid(
    read_fixture: ReadFixture, cyclonedx_validator: Draft7Validator
) -> None:
    parsed = parse_requirements(read_fixture("requirements/unpinned.txt"))

    cyclonedx_validator.validate(sbom_for(list(parsed.components)))


def test_npm_sbom_is_valid(read_fixture: ReadFixture, cyclonedx_validator: Draft7Validator) -> None:
    parsed = parse_package_lock(read_fixture("npm/lockfile_v3.json"))

    cyclonedx_validator.validate(sbom_for(list(parsed.components)))


def test_mixed_sbom_is_valid(
    read_fixture: ReadFixture, cyclonedx_validator: Draft7Validator
) -> None:
    python = parse_requirements(read_fixture("requirements/normal.txt")).components
    node = parse_package_lock(read_fixture("npm/edge_cases.json")).components

    cyclonedx_validator.validate(sbom_for([*python, *node]))


def test_empty_sbom_is_valid(cyclonedx_validator: Draft7Validator) -> None:
    cyclonedx_validator.validate(sbom_for([]))


# --- The validator itself rejects bad documents, so the tests above mean something ---


def test_validator_rejects_wrong_bom_format(cyclonedx_validator: Draft7Validator) -> None:
    sbom = copy.deepcopy(sbom_for([]))
    sbom["bomFormat"] = "SPDX"

    assert not cyclonedx_validator.is_valid(sbom)


def test_validator_rejects_bad_serial_number(cyclonedx_validator: Draft7Validator) -> None:
    sbom = copy.deepcopy(sbom_for([]))
    sbom["serialNumber"] = "not-a-urn"

    assert not cyclonedx_validator.is_valid(sbom)


def test_validator_resolves_the_spdx_schema(cyclonedx_validator: Draft7Validator) -> None:
    flask = Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True)
    sbom = copy.deepcopy(sbom_for([flask]))

    sbom["components"][0]["licenses"] = [{"license": {"id": "BSD-3-Clause"}}]
    assert cyclonedx_validator.is_valid(sbom)

    sbom["components"][0]["licenses"] = [{"license": {"id": "NOT-A-REAL-LICENCE"}}]
    assert not cyclonedx_validator.is_valid(sbom)
