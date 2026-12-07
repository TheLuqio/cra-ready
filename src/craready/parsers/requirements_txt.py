"""Parser for pip `requirements.txt` files. See docs/decisions.md D2 and D5."""

import re
from collections.abc import Iterator

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from craready.models import Component, Ecosystem, ParseResult, ParseWarning

# pip only treats `#` as a comment at the start of a line or after whitespace,
# so a `#` inside a URL fragment such as `...#egg=name` is kept.
_COMMENT = re.compile(r"(^|\s)#.*$")

# Per-requirement options such as `--hash=sha256:...` follow the requirement itself.
_TRAILING_OPTIONS = re.compile(r"\s+--?[A-Za-z].*$")

# Options that pull in dependencies from somewhere we do not follow.
_UNFOLLOWED_OPTIONS = ("-r", "--requirement", "-e", "--editable")

_PINNING_OPERATORS = ("==", "===")


def parse_requirements(text: str) -> ParseResult:
    """Parse the text of a requirements.txt file into components and warnings."""
    components: dict[tuple[str, str | None], Component] = {}
    warnings: list[ParseWarning] = []

    for line_number, line in _logical_lines(text):
        result = _parse_line(line_number, line)
        if isinstance(result, ParseWarning):
            warnings.append(result)
        elif result is not None:
            components.setdefault((result.name, result.version), result)

    return ParseResult(components=tuple(components.values()), warnings=tuple(warnings))


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (line number, line) with comments removed and `\\` continuations joined.

    The line number is where the logical line starts, so warnings point at the right place.
    """
    pending = ""
    start = 0
    for number, raw in enumerate(text.removeprefix("﻿").splitlines(), start=1):
        if not pending:
            start = number
        line = _COMMENT.sub("", raw).rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        full = (pending + line).strip()
        pending = ""
        if full:
            yield start, full
    if pending.strip():
        yield start, pending.strip()


def _parse_line(line_number: int, line: str) -> Component | ParseWarning | None:
    """Turn one logical line into a component, a warning, or nothing (ignored option)."""
    if line.startswith("-"):
        return _option_warning(line_number, line)

    requirement_text = _TRAILING_OPTIONS.sub("", line)
    try:
        requirement = Requirement(requirement_text)
    except InvalidRequirement:
        return ParseWarning(line_number, f"Could not parse requirement: {line!r}")

    if requirement.url:
        return ParseWarning(line_number, f"Direct URL requirement not checked: {requirement.name}")

    return Component(
        name=canonicalize_name(requirement.name),
        version=_pinned_version(requirement),
        ecosystem=Ecosystem.PYPI,
        is_direct=True,
    )


def _option_warning(line_number: int, line: str) -> ParseWarning | None:
    """Warn about options that hide dependencies; ignore the rest (e.g. `--index-url`)."""
    option = line.split(maxsplit=1)[0].split("=", 1)[0]
    if option in _UNFOLLOWED_OPTIONS:
        return ParseWarning(line_number, f"Option not followed, dependencies not checked: {line}")
    return None


def _pinned_version(requirement: Requirement) -> str | None:
    """Return the exact version if the requirement pins one, otherwise None.

    Only a single `==` or `===` without a wildcard counts: `==1.*` or `>=1.0` could
    install many versions, so we cannot say which one is in use.
    """
    specifiers = list(requirement.specifier)
    if len(specifiers) != 1:
        return None
    specifier = specifiers[0]
    if specifier.operator in _PINNING_OPERATORS and "*" not in specifier.version:
        return specifier.version
    return None
