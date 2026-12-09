"""Checks the GitHub Actions files: every action pinned to a commit SHA (decision D28)."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
WORKFLOWS = [
    ROOT / ".github" / "workflows" / "ci.yml",
    ROOT / "examples" / "github-action-gate.yml",
]

USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<action>\S+?)@(?P<ref>\S+)(?P<comment>.*)$")
PINNED = re.compile(r"^[0-9a-f]{40}$")
TAG_COMMENT = re.compile(r"^\s+# v\d+\.\d+\.\d+$")


def uses_lines(path: Path) -> list[re.Match[str]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [match for line in lines if (match := USES.match(line))]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_with_its_tag(path: Path) -> None:
    found = uses_lines(path)

    assert found, "the check found no actions, so it would pass for the wrong reason"
    for match in found:
        assert PINNED.match(match["ref"]), f"{match['action']} is not pinned to a commit SHA"
        assert TAG_COMMENT.match(match["comment"]), f"{match['action']} has no '# vX.Y.Z'"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflows_only_read_the_repository(path: Path) -> None:
    text = path.read_text(encoding="utf-8")

    assert "permissions:\n  contents: read\n" in text
    assert "persist-credentials: false" in text


def test_the_pin_check_rejects_tags_and_short_shas() -> None:
    for line in ["- uses: actions/checkout@v7", "- uses: actions/checkout@3d3c42e # v7.0.1"]:
        match = USES.match(line)
        assert match is not None
        assert not PINNED.match(match["ref"])
