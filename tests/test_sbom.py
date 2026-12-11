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
FLASK = Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True)


def sbom_for(components: list[Component]) -> dict:
    return copy.deepcopy(build_sbom(components, "demo", SERIAL, TIMESTAMP))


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
    assert sbom_for([requests]) == sbom_for([requests])  # same input, same output


def test_component_entries() -> None:
    babel = Component("@babel/core", "7.24.0", Ecosystem.NPM, is_direct=True)
    unpinned = Component("flask", None, Ecosystem.PYPI, is_direct=True)
    ms = Component("ms", "2.1.3", Ecosystem.NPM, is_direct=True)
    scoped, flask, _ = sbom_for(
        [babel, unpinned, ms, Component("ms", "2.1.3", Ecosystem.NPM, False)]
    )["components"]  # the duplicate purl appears once

    assert (scoped["group"], scoped["name"]) == ("@babel", "core")
    assert scoped["purl"] == "pkg:npm/%40babel/core@7.24.0"
    assert "version" not in flask
    assert flask["purl"] == "pkg:pypi/flask"


def test_timestamp_is_converted_to_utc_and_must_be_aware() -> None:
    local_time = datetime(2026, 12, 7, 22, 30, 0, 123456, tzinfo=timezone(timedelta(hours=1)))

    assert build_sbom([], "demo", SERIAL, local_time)["metadata"]["timestamp"] == (
        "2026-12-07T21:30:00Z"
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        build_sbom([], "demo", SERIAL, datetime(2026, 12, 7, 21, 30))


# --- Validation against the official CycloneDX 1.5 schema ---


@pytest.mark.parametrize(
    "fixtures",
    [
        [],
        ["requirements/unpinned.txt"],
        ["npm/lockfile_v3.json"],
        ["requirements/normal.txt", "npm/edge_cases.json"],
    ],
)
def test_generated_sboms_are_valid(read_fixture: ReadFixture, fixtures: list[str]) -> None:
    parsers = {"requirements": parse_requirements, "npm": parse_package_lock}
    components = []
    for name in fixtures:
        parse = parsers[name.split("/")[0]]
        components.extend(parse(read_fixture(name)).components)

    assert validate_sbom(sbom_for(components)) == ()


def broken(change: Callable[[dict], object]) -> dict:
    sbom = sbom_for([FLASK])
    change(sbom)
    return sbom


@pytest.mark.parametrize(
    ("sbom", "expected"),
    [
        (broken(lambda s: s.update(bomFormat="SPDX")), [("bomFormat", "'CycloneDX'")]),
        (broken(lambda s: s.update(serialNumber="x")), [("serialNumber", "")]),
        (
            broken(lambda s: s["components"][0].pop("name")),
            [("components/0", "'name' is a required property")],
        ),
        (
            broken(lambda s: s.pop("specVersion")),
            [("(document)", "'specVersion' is a required property")],
        ),
        (  # several problems, all reported in order
            broken(lambda s: s.update(serialNumber="x", bomFormat="SPDX")),
            [("bomFormat", ""), ("serialNumber", "")],
        ),
    ],
)
def test_validator_reports_problems_with_their_place(
    sbom: dict, expected: list[tuple[str, str]]
) -> None:
    problems = [problem.split(": ", 1) for problem in validate_sbom(sbom)]

    assert [place for place, _ in problems] == [place for place, _ in expected]
    for (_, message), (_, text) in zip(problems, expected, strict=True):
        assert text in message


def test_spdx_schema_is_resolved_from_the_package() -> None:
    sbom = sbom_for([FLASK])

    sbom["components"][0]["licenses"] = [{"license": {"id": "BSD-3-Clause"}}]
    assert validate_sbom(sbom) == ()

    sbom["components"][0]["licenses"] = [{"license": {"id": "NOT-A-REAL-LICENCE"}}]
    assert validate_sbom(sbom) != ()
