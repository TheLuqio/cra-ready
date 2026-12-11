"""The matching logic of the evaluation (scripts/comparison.py)."""

import pytest
from comparison import compare, make_finding, match_keys, normalise_name


@pytest.mark.parametrize(
    ("name", "ecosystem", "expected"),
    [
        ("Flask_SQLAlchemy", "PyPI", "flask-sqlalchemy"),
        ("zope.interface", "PyPI", "zope-interface"),
        ("@Babel/Core", "npm", "@Babel/Core"),
    ],
)
def test_normalise_name(name: str, ecosystem: str, expected: str) -> None:
    assert normalise_name(name, ecosystem) == expected


def test_match_keys_prefer_cve_and_ghsa_ids() -> None:
    both = make_finding("a", "npm", ["PYSEC-1", "cve-1", "GHSA-x"])

    assert match_keys(both) == {"CVE-1", "GHSA-X"}
    assert match_keys(make_finding("a", "npm", ["PYSEC-1"])) == {"PYSEC-1"}


def test_compare_matches_through_aliases_and_sorts_by_tool() -> None:
    ours = [
        make_finding("Django", "PyPI", ["PYSEC-1", "CVE-1"]),
        make_finding("django", "PyPI", ["GHSA-2"]),  # same as theirs through their alias
        make_finding("pillow", "PyPI", ["GHSA-3"]),
        make_finding("rsa", "PyPI", ["PYSEC-9"]),  # no CVE or GHSA: matched by its own ID
    ]
    theirs = [
        make_finding("django", "PyPI", ["GHSA-1", "CVE-1"]),
        make_finding("django", "PyPI", ["GHSA-2", "CVE-2"]),
        make_finding("pillow", "PyPI", ["GHSA-4"]),
        make_finding("rsa", "PyPI", ["PYSEC-9"]),
        make_finding("urllib3", "PyPI", ["GHSA-3"]),  # same ID, other package: no match
    ]

    result = compare(ours, theirs)

    assert result["both"] == [
        {"package": "django", "ids": ["CVE-1", "GHSA-1", "PYSEC-1"]},
        {"package": "django", "ids": ["CVE-2", "GHSA-2"]},
        {"package": "rsa", "ids": ["PYSEC-9"]},
    ]
    assert result["craready_only"] == [{"package": "pillow", "ids": ["GHSA-3"]}]
    assert result["other_only"] == [
        {"package": "pillow", "ids": ["GHSA-4"]},
        {"package": "urllib3", "ids": ["GHSA-3"]},
    ]


def test_compare_counts_a_package_once_per_vulnerability() -> None:
    # Two installed versions of one package with the same advisory are one pair.
    ours = [make_finding("lodash", "npm", ["GHSA-1"]), make_finding("lodash", "npm", ["GHSA-1"])]
    theirs = [make_finding("lodash", "npm", ["GHSA-1"])]

    assert compare(ours, theirs)["both"] == [{"package": "lodash", "ids": ["GHSA-1"]}]
