from collections.abc import Callable

import pytest

from craready.models import Component, Ecosystem
from craready.parsers import ParseError
from craready.parsers.npm_lock import parse_package_lock

ReadFixture = Callable[[str], str]


def npm(name: str, version: str, is_direct: bool = False) -> Component:
    return Component(name, version, Ecosystem.NPM, is_direct)


# --- The five cases every parser must cover ---


def test_normal_v3_lockfile(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/lockfile_v3.json"))

    assert result.components == (
        npm("@babel/core", "7.24.0", is_direct=True),
        npm("body-parser", "1.20.1"),
        npm("debug", "2.6.9"),
        npm("express", "4.18.2", is_direct=True),
        npm("ms", "2.0.0"),
        npm("send", "0.18.0"),
        npm("ms", "2.1.3"),
    )
    assert result.warnings == ()


def test_empty_file_raises(read_fixture: ReadFixture) -> None:
    with pytest.raises(ParseError, match="not valid JSON"):
        parse_package_lock(read_fixture("npm/empty.json"))


def test_blank_lines_are_fine(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/blank_lines.json"))

    assert result.components == (npm("lodash", "4.17.21", is_direct=True),)


def test_comments_are_not_valid_json() -> None:
    text = '{\n  // npm never writes comments\n  "lockfileVersion": 3, "packages": {}\n}'

    with pytest.raises(ParseError, match="not valid JSON"):
        parse_package_lock(text)


def test_entry_without_version_is_skipped_with_warning(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/edge_cases.json"))

    assert "no-version" not in {c.name for c in result.components}
    assert any(
        "node_modules/no-version" in w.message and "no version" in w.message
        for w in result.warnings
    )


def test_malformed_json_raises(read_fixture: ReadFixture) -> None:
    with pytest.raises(ParseError, match="not valid JSON"):
        parse_package_lock(read_fixture("npm/malformed.json"))


def test_malformed_entry_is_skipped_with_warning(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/edge_cases.json"))

    assert any("node_modules/not-an-object" in w.message for w in result.warnings)
    assert all(w.line is None for w in result.warnings)


# --- Lockfile versions ---


def test_v2_lockfile_uses_packages_section(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/lockfile_v2.json"))

    assert result.components == (npm("lodash", "4.17.21", is_direct=True),)


def test_v1_lockfile_is_rejected(read_fixture: ReadFixture) -> None:
    with pytest.raises(ParseError, match="lockfileVersion 1"):
        parse_package_lock(read_fixture("npm/lockfile_v1.json"))


def test_missing_lockfile_version_is_rejected() -> None:
    with pytest.raises(ParseError, match="lockfileVersion None"):
        parse_package_lock('{"packages": {}}')


def test_missing_packages_section_is_rejected() -> None:
    with pytest.raises(ParseError, match="no 'packages' section"):
        parse_package_lock('{"lockfileVersion": 3}')


def test_top_level_json_must_be_an_object() -> None:
    with pytest.raises(ParseError, match="JSON object"):
        parse_package_lock("[]")


# --- Tree rules ---


def test_transitive_dependency_is_not_direct(read_fixture: ReadFixture) -> None:
    components = parse_package_lock(read_fixture("npm/lockfile_v3.json")).components

    assert npm("send", "0.18.0") in components


def test_scoped_package_name_and_purl(read_fixture: ReadFixture) -> None:
    babel = parse_package_lock(read_fixture("npm/lockfile_v3.json")).components[0]

    assert babel.name == "@babel/core"
    assert babel.purl == "pkg:npm/%40babel/core@7.24.0"


def test_same_version_at_two_paths_gives_one_component(read_fixture: ReadFixture) -> None:
    components = parse_package_lock(read_fixture("npm/lockfile_v3.json")).components

    assert [c for c in components if c.name == "debug"] == [npm("debug", "2.6.9")]


def test_two_versions_of_one_package_are_both_kept(read_fixture: ReadFixture) -> None:
    components = parse_package_lock(read_fixture("npm/lockfile_v3.json")).components

    assert [c.version for c in components if c.name == "ms"] == ["2.0.0", "2.1.3"]


def test_nested_copy_of_a_direct_dependency_is_not_direct() -> None:
    text = """{
      "lockfileVersion": 3,
      "packages": {
        "": {"dependencies": {"debug": "^4.0.0"}},
        "node_modules/debug": {"version": "4.3.4"},
        "node_modules/send/node_modules/debug": {"version": "2.6.9"}
      }
    }"""

    assert parse_package_lock(text).components == (
        npm("debug", "4.3.4", is_direct=True),
        npm("debug", "2.6.9"),
    )


def test_duplicate_is_direct_if_any_copy_is_direct() -> None:
    text = """{
      "lockfileVersion": 3,
      "packages": {
        "": {"dependencies": {"ms": "^2.1.3"}},
        "node_modules/send/node_modules/ms": {"version": "2.1.3"},
        "node_modules/ms": {"version": "2.1.3"}
      }
    }"""

    assert parse_package_lock(text).components == (npm("ms", "2.1.3", is_direct=True),)


def test_alias_uses_the_real_package_name(read_fixture: ReadFixture) -> None:
    components = parse_package_lock(read_fixture("npm/edge_cases.json")).components

    assert npm("lodash", "4.17.21", is_direct=True) in components


def test_workspace_packages_and_links_are_skipped(read_fixture: ReadFixture) -> None:
    result = parse_package_lock(read_fixture("npm/edge_cases.json"))

    assert "utils" not in {c.name for c in result.components}
    assert not any("utils" in w.message for w in result.warnings)


def test_root_entry_without_dependencies_means_nothing_is_direct() -> None:
    text = '{"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.1.3"}}}'

    assert parse_package_lock(text).components == (npm("ms", "2.1.3"),)


def test_malformed_root_entry_means_nothing_is_direct() -> None:
    text = (
        '{"lockfileVersion": 3, "packages": {"": "oops", "node_modules/ms": {"version": "2.1.3"}}}'
    )

    assert parse_package_lock(text).components == (npm("ms", "2.1.3"),)
