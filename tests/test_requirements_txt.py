from collections.abc import Callable

import pytest

from craready.models import Component, Ecosystem
from craready.parsers.requirements_txt import parse_requirements

ReadFixture = Callable[[str], str]


def pypi(name: str, version: str | None) -> Component:
    return Component(name, version, Ecosystem.PYPI, is_direct=True)


def versions(text: str) -> list[tuple[str, str | None]]:
    return [(c.name, c.version) for c in parse_requirements(text).components]


# --- The five cases every parser must cover ---


@pytest.mark.parametrize(
    ("fixture", "components"),
    [
        (
            "normal.txt",
            [
                ("requests", "2.31.0"),
                ("django", "4.2.7"),
                ("urllib3", "1.26.18"),
                ("jinja2", "3.1.2"),
            ],
        ),
        ("empty.txt", []),
        ("comments_and_blanks.txt", [("flask", "3.0.0"), ("python-dateutil", "2.8.2")]),
    ],
)
def test_files_without_warnings(read_fixture: ReadFixture, fixture: str, components: list) -> None:
    result = parse_requirements(read_fixture(f"requirements/{fixture}"))

    assert result.components == tuple(pypi(name, version) for name, version in components)
    assert result.warnings == ()


def test_unpinned_versions(read_fixture: ReadFixture) -> None:
    assert versions(read_fixture("requirements/unpinned.txt")) == [
        ("requests", None),
        ("flask", None),
        ("numpy", None),
        ("pandas", None),
        ("six", None),
        ("attrs", "23.1.0"),
    ]


def test_malformed_lines_are_skipped_with_warnings(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/malformed.txt"))

    assert [c.name for c in result.components] == ["requests", "flask"]
    assert [w.line for w in result.warnings] == [2, 3]
    assert "this is not a requirement" in result.warnings[0].message


# --- pip-compile output and pip options ---


def test_hashes_continuations_and_options(read_fixture: ReadFixture) -> None:
    result = parse_requirements(read_fixture("requirements/options_and_hashes.txt"))
    messages = {w.line: w.message for w in result.warnings}

    assert versions(read_fixture("requirements/options_and_hashes.txt")) == [
        ("certifi", "2023.7.22"),
        ("django", "4.2.7"),
    ]
    assert set(messages) == {3, 4, 10}
    assert "-r base.txt" in messages[3]
    assert "-e ./local-package" in messages[4]
    assert "pip" in messages[10]


# --- Smaller rules ---


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("--index-url https://pypi.org/simple\n", []),  # ignored silently
        ("Foo_Bar.Baz==1.0\n", [("foo-bar-baz", "1.0")]),
        ('requests[socks]==2.31.0 ; python_version >= "3.8"\n', [("requests", "2.31.0")]),
        ("six===1.16.0\n", [("six", "1.16.0")]),
        ("flask==3.0.0\nFlask==3.0.0\n", [("flask", "3.0.0")]),
        (
            'numpy==1.24.4 ; python_version < "3.9"\nnumpy==1.26.2 ; python_version >= "3.9"\n',
            [("numpy", "1.24.4"), ("numpy", "1.26.2")],
        ),
        ("﻿requests==2.31.0\n", [("requests", "2.31.0")]),  # byte order mark
        ("requests==2.31.0 \\", [("requests", "2.31.0")]),  # continuation on the last line
    ],
)
def test_smaller_rules(text: str, expected: list[tuple[str, str]]) -> None:
    assert versions(text) == expected
    assert parse_requirements(text).warnings == ()


def test_hash_inside_url_is_not_a_comment() -> None:
    result = parse_requirements("pkg @ https://example.org/pkg.whl#sha256=abc\n")

    assert result.warnings[0].message == "Direct URL requirement not checked: pkg"
