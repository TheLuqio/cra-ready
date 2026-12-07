from collections.abc import Callable

from craready.models import Component, Ecosystem
from craready.parsers.requirements_txt import parse_requirements

ReadFixture = Callable[[str], str]


def versions(text: str) -> dict[str, str | None]:
    """Map component name to version, for compact assertions."""
    return {c.name: c.version for c in parse_requirements(text).components}


# --- The five cases every parser must cover ---


def test_normal_file(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/normal.txt"))

    assert result.components == (
        Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True),
        Component("django", "4.2.7", Ecosystem.PYPI, is_direct=True),
        Component("urllib3", "1.26.18", Ecosystem.PYPI, is_direct=True),
        Component("jinja2", "3.1.2", Ecosystem.PYPI, is_direct=True),
    )
    assert result.warnings == ()


def test_empty_file(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/empty.txt"))

    assert result.components == ()
    assert result.warnings == ()


def test_comments_and_blank_lines(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/comments_and_blanks.txt"))

    assert result.components == (
        Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True),
        Component("python-dateutil", "2.8.2", Ecosystem.PYPI, is_direct=True),
    )
    assert result.warnings == ()


def test_unpinned_versions(read_fixture: ReadFixture) -> None:
    assert versions(read_fixture("requirements/unpinned.txt")) == {
        "requests": None,
        "flask": None,
        "numpy": None,
        "pandas": None,
        "six": None,
        "attrs": "23.1.0",
    }


def test_malformed_lines_are_skipped_with_warnings(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/malformed.txt"))

    assert [c.name for c in result.components] == ["requests", "flask"]
    assert [w.line for w in result.warnings] == [2, 3]
    assert "this is not a requirement" in result.warnings[0].message


# --- pip-compile output and pip options ---


def test_hashes_and_line_continuations(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/options_and_hashes.txt"))

    assert {c.name: c.version for c in result.components} == {
        "certifi": "2023.7.22",
        "django": "4.2.7",
    }


def test_options_that_hide_dependencies_produce_warnings(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/options_and_hashes.txt"))
    messages = {w.line: w.message for w in result.warnings}

    assert set(messages) == {3, 4, 10}
    assert "-r base.txt" in messages[3]
    assert "-e ./local-package" in messages[4]
    assert "pip" in messages[10]


def test_index_url_option_is_ignored_silently() -> None:
    result = parse_requirements("--index-url https://pypi.org/simple\n")

    assert result.components == ()
    assert result.warnings == ()


# --- Smaller rules ---


def test_names_are_normalised() -> None:
    assert versions("Foo_Bar.Baz==1.0\n") == {"foo-bar-baz": "1.0"}


def test_extras_and_markers_do_not_change_name_or_version() -> None:
    assert versions('requests[socks]==2.31.0 ; python_version >= "3.8"\n') == {"requests": "2.31.0"}


def test_triple_equals_counts_as_pinned() -> None:
    assert versions("six===1.16.0\n") == {"six": "1.16.0"}


def test_hash_inside_url_is_not_a_comment() -> None:
    result = parse_requirements("pkg @ https://example.org/pkg.whl#sha256=abc\n")

    assert result.warnings[0].message == "Direct URL requirement not checked: pkg"


def test_duplicate_lines_give_one_component() -> None:
    assert len(parse_requirements("flask==3.0.0\nFlask==3.0.0\n").components) == 1


def test_same_package_with_two_pinned_versions_keeps_both() -> None:
    text = 'numpy==1.24.4 ; python_version < "3.9"\nnumpy==1.26.2 ; python_version >= "3.9"\n'
    assert [c.version for c in parse_requirements(text).components] == ["1.24.4", "1.26.2"]


def test_byte_order_mark_is_ignored() -> None:
    assert versions("﻿requests==2.31.0\n") == {"requests": "2.31.0"}


def test_continuation_on_last_line() -> None:
    assert versions("requests==2.31.0 \\") == {"requests": "2.31.0"}
