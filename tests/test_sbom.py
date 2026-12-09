import copy
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest

from craready.models import Component, Ecosystem
from craready.parsers.npm_lock import parse_package_lock
from craready.parsers.requirements_txt import parse_requirements
from craready.sbom import build_sbom, validate_sbom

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


def test_python_sbom_is_valid(read_fixture: ReadFixture) -> None:
    parsed = parse_requirements(read_fixture("requirements/unpinned.txt"))

    assert validate_sbom(sbom_for(list(parsed.components))) == ()


def test_npm_sbom_is_valid(read_fixture: ReadFixture) -> None:
    parsed = parse_package_lock(read_fixture("npm/lockfile_v3.json"))

    assert validate_sbom(sbom_for(list(parsed.components))) == ()


def test_mixed_sbom_is_valid(read_fixture: ReadFixture) -> None:
    python = parse_requirements(read_fixture("requirements/normal.txt")).components
    node = parse_package_lock(read_fixture("npm/edge_cases.json")).components

    assert validate_sbom(sbom_for([*python, *node])) == ()


def test_empty_sbom_is_valid() -> None:
    assert validate_sbom(sbom_for([])) == ()


# --- The validator rejects bad documents, so the tests above mean something ---


def test_wrong_bom_format_is_reported() -> None:
    sbom = copy.deepcopy(sbom_for([]))
    sbom["bomFormat"] = "SPDX"

    (problem,) = validate_sbom(sbom)
    assert problem.startswith("bomFormat: ")
    assert "'CycloneDX'" in problem


def test_bad_serial_number_is_reported() -> None:
    sbom = copy.deepcopy(sbom_for([]))
    sbom["serialNumber"] = "not-a-urn"

    (problem,) = validate_sbom(sbom)
    assert problem.startswith("serialNumber: ")


def test_problem_in_a_component_names_its_position() -> None:
    flask = Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True)
    sbom = copy.deepcopy(sbom_for([flask]))
    del sbom["components"][0]["name"]

    (problem,) = validate_sbom(sbom)
    assert problem.startswith("components/0: ")
    assert "'name' is a required property" in problem


def test_missing_top_level_field_is_reported_for_the_document() -> None:
    sbom = copy.deepcopy(sbom_for([]))
    del sbom["specVersion"]

    assert validate_sbom(sbom) == ("(document): 'specVersion' is a required property",)


def test_several_problems_are_all_reported_in_order() -> None:
    sbom = copy.deepcopy(sbom_for([]))
    sbom["serialNumber"] = "not-a-urn"
    sbom["bomFormat"] = "SPDX"

    problems = validate_sbom(sbom)
    assert [p.split(":")[0] for p in problems] == ["bomFormat", "serialNumber"]


def test_spdx_schema_is_resolved_from_the_package() -> None:
    flask = Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True)
    sbom = copy.deepcopy(sbom_for([flask]))

    sbom["components"][0]["licenses"] = [{"license": {"id": "BSD-3-Clause"}}]
    assert validate_sbom(sbom) == ()

    sbom["components"][0]["licenses"] = [{"license": {"id": "NOT-A-REAL-LICENCE"}}]
    assert validate_sbom(sbom) != ()
