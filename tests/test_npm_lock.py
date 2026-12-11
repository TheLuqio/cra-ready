from collections.abc import Callable

import pytest

from craready.models import Component, Ecosystem
from craready.parsers import ParseError
from craready.parsers.npm_lock import parse_package_lock

ReadFixture = Callable[[str], str]


def npm(name: str, version: str, is_direct: bool = False) -> Component:
    return Component(name, version, Ecosystem.NPM, is_direct)


def lockfile(packages: str) -> str:
    return '{"lockfileVersion": 3, "packages": {' + packages + "}}"


# --- The five cases every parser must cover ---


def test_normal_v3_lockfile(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/lockfile_v3.json"))

    # Scoped names stay whole; the transitive debug appears once although it is at two
    # paths; both versions of ms are kept.
    assert result.components == (
        npm("@babel/core", "7.24.0", is_direct=True),
        npm("body-parser", "1.20.1"),
        npm("debug", "2.6.9"),
        npm("express", "4.18.2", is_direct=True),
        npm("ms", "2.0.0"),
        npm("send", "0.18.0"),
        npm("ms", "2.1.3"),
    )
    assert result.components[0].purl == "pkg:npm/%40babel/core@7.24.0"
    assert result.warnings == ()


def test_blank_lines_are_fine(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/blank_lines.json"))

    assert result.components == (npm("lodash", "4.17.21", is_direct=True),)


def test_edge_cases(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/edge_cases.json"))
    names = {c.name for c in result.components}
    messages = " ".join(w.message for w in result.warnings)

    assert npm("lodash", "4.17.21", is_direct=True) in result.components  # alias: real name
    assert "no-version" not in names and "node_modules/no-version" in messages
    assert "node_modules/not-an-object" in messages  # malformed entry, skipped
    assert "utils" not in names and "utils" not in messages  # workspace link, skipped
    assert all(w.line is None for w in result.warnings)


@pytest.mark.parametrize(
    ("fixture", "text", "error"),
    [
        ("npm/empty.json", None, "not valid JSON"),
        ("npm/malformed.json", None, "not valid JSON"),
        ("npm/lockfile_v1.json", None, "lockfileVersion 1"),
        (None, '{\n  // comment\n  "lockfileVersion": 3, "packages": {}\n}', "not valid JSON"),
        (None, '{"packages": {}}', "lockfileVersion None"),
        (None, '{"lockfileVersion": 3}', "no 'packages' section"),
        (None, "[]", "JSON object"),
    ],
)
def test_invalid_files_are_rejected(
    read_fixture: ReadFixture, fixture: str | None, text: str | None, error: str
) -> None:
    with pytest.raises(ParseError, match=error):
        parse_package_lock(read_fixture(fixture) if fixture else text or "")


def test_v2_lockfile_uses_packages_section(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/lockfile_v2.json"))

    assert result.components == (npm("lodash", "4.17.21", is_direct=True),)


# --- Which copies are direct ---


@pytest.mark.parametrize(
    ("packages", "expected"),
    [
        (  # a nested copy of a direct dependency is not direct
            '"": {"dependencies": {"debug": "^4.0.0"}}, "node_modules/debug": {"version": "4.3.4"},'
            ' "node_modules/send/node_modules/debug": {"version": "2.6.9"}',
            [npm("debug", "4.3.4", is_direct=True), npm("debug", "2.6.9")],
        ),
        (  # a duplicate is direct if any copy is
            '"": {"dependencies": {"ms": "^2.1.3"}},'
            ' "node_modules/send/node_modules/ms": {"version": "2.1.3"},'
            ' "node_modules/ms": {"version": "2.1.3"}',
            [npm("ms", "2.1.3", is_direct=True)],
        ),
        ('"node_modules/ms": {"version": "2.1.3"}', [npm("ms", "2.1.3")]),  # no root entry
        ('"": "oops", "node_modules/ms": {"version": "2.1.3"}', [npm("ms", "2.1.3")]),
    ],
)
def test_direct_dependencies(packages: str, expected: list[Component]) -> None:
    assert parse_package_lock(lockfile(packages)).components == tuple(expected)
