"""Checks the architecture rules by reading every module's imports.

- Layers (docs/architecture.md): a module imports only from lower layers.
- Network (D16, D24): only osv_client.py and kev.py import fetch.py; cli.py may import only
  fetch.make_client. httpx is imported only by those, fetch.py, and scanner.py, which uses
  it only to name the client's type (D23).
"""

import ast
from pathlib import Path

import pytest

SOURCE = Path(__file__).parent.parent / "src" / "craready"
MODULES = sorted(SOURCE.rglob("*.py"))

# Lowest first. A package (parsers, report) counts as one unit: its modules may import
# each other.
LAYERS = (
    {"config"},
    {"models"},
    {"parsers", "sbom", "osv_records", "scoring", "cache", "fetch"},
    {"remediation", "cra_checks", "osv_client", "kev"},
    {"report", "scanner"},
    {"cli"},
)
MAY_IMPORT_FETCH = {"osv_client.py", "kev.py"}
MAY_IMPORT_HTTPX = {"fetch.py", "osv_client.py", "kev.py", "scanner.py"}


def imported_modules(source: str) -> set[str]:
    """Every module `source` imports, plus `module.name` for each name imported from one,
    e.g. {"httpx", "craready.fetch", "craready.fetch.make_client"}."""
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
    return modules


def unit(module: str) -> str:
    """The unit a dotted module belongs to: craready.parsers.npm_lock -> parsers."""
    parts = module.split(".")
    return parts[1] if len(parts) > 1 else "__init__"


def layer(name: str) -> int:
    return next(index for index, units in enumerate(LAYERS) if name in units)


def module_name(path: Path) -> str:
    relative = path.relative_to(SOURCE.parent).with_suffix("")
    return ".".join(relative.parts).removesuffix(".__init__")


def upward_imports(module: str, imports: set[str]) -> list[str]:
    """The craready imports of `module` that do not go to a lower layer or its own package."""
    own = unit(module)
    if own == "__init__":
        return []  # the package's own __init__ holds only the version
    # Names like craready.__version__ come from the package root, which holds only the version.
    targets = {unit(m) for m in imports if m.startswith("craready.")} - {"__version__"}
    return sorted(t for t in targets if t != own and layer(t) >= layer(own))


def fetch_rule_broken(file_name: str, source: str) -> bool:
    imports = imported_modules(source)
    fetch_imports = {m for m in imports if m == "craready.fetch" or m.startswith("craready.fetch.")}
    if not fetch_imports or file_name in MAY_IMPORT_FETCH:
        return False
    if file_name == "cli.py":
        # `from craready.fetch import make_client` gives exactly these two entries.
        return fetch_imports != {"craready.fetch", "craready.fetch.make_client"}
    return True


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_every_module_is_in_a_layer() -> None:
    assert {unit(module_name(p)) for p in MODULES} - {"__init__"} == set().union(*LAYERS)


@pytest.mark.parametrize("path", MODULES, ids=module_name)
def test_module_follows_the_rules(path: Path) -> None:
    imports = imported_modules(read(path))

    assert upward_imports(module_name(path), imports) == []
    assert not fetch_rule_broken(path.name, read(path))
    if path.name not in MAY_IMPORT_HTTPX:
        assert not any(m == "httpx" or m.startswith("httpx.") for m in imports)


# --- The checks detect what they should, so passing them means something ---


@pytest.mark.parametrize(
    ("module", "imports", "found"),
    [
        ("craready.scoring", {"craready.models", "craready.scanner"}, ["scanner"]),
        ("craready.cra_checks", {"craready.remediation"}, ["remediation"]),
        ("craready.parsers.npm_lock", {"craready.parsers"}, []),
        ("craready.report.render", {"craready.remediation"}, []),
    ],
)
def test_upward_imports_are_found(module: str, imports: set[str], found: list[str]) -> None:
    assert upward_imports(module, imports) == found


@pytest.mark.parametrize(
    ("file_name", "source", "broken"),
    [
        ("cli.py", "from craready.fetch import make_client\n", False),
        ("cli.py", "from craready.fetch import make_client, get_json\n", True),
        ("cli.py", "import craready.fetch\n", True),
        ("scanner.py", "from craready.fetch import make_client\n", True),
        ("scoring.py", "import craready.fetch\n", True),
    ],
)
def test_fetch_rule_is_enforced(file_name: str, source: str, broken: bool) -> None:
    assert fetch_rule_broken(file_name, source) is broken
