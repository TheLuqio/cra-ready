"""Checks the layer rule: a module imports only from lower layers, never from its own layer
or a higher one. The layers are described in docs/architecture.md."""

import ast
from pathlib import Path

import pytest

SOURCE = Path(__file__).parent.parent / "src" / "craready"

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


def unit(module: str) -> str:
    """The unit a dotted module belongs to: craready.parsers.npm_lock -> parsers."""
    parts = module.split(".")
    return parts[1] if len(parts) > 1 else "__init__"


def layer(name: str) -> int:
    return next(index for index, units in enumerate(LAYERS) if name in units)


def module_name(path: Path) -> str:
    relative = path.relative_to(SOURCE.parent).with_suffix("")
    return ".".join(relative.parts).removesuffix(".__init__")


def craready_imports(path: Path) -> set[str]:
    imports: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
        elif isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
    return {m for m in imports if m.startswith("craready.")}


def upward_imports(module: str, imports: set[str]) -> list[str]:
    """The imports of `module` that do not go to a lower layer (or to its own package)."""
    own = unit(module)
    if own == "__init__":
        return []  # the package's own __init__ holds only the version
    return [m for m in sorted(imports) if unit(m) != own and layer(unit(m)) >= layer(own)]


MODULES = sorted(SOURCE.rglob("*.py"))


def test_every_module_is_in_a_layer() -> None:
    units = {unit(module_name(p)) for p in MODULES} - {"__init__"}
    assert units == set().union(*LAYERS)


@pytest.mark.parametrize("path", MODULES, ids=module_name)
def test_modules_import_only_from_lower_layers(path: Path) -> None:
    assert upward_imports(module_name(path), craready_imports(path)) == []


def test_an_import_from_a_higher_layer_is_found() -> None:
    imports = {"craready.models", "craready.scanner"}
    assert upward_imports("craready.scoring", imports) == ["craready.scanner"]


def test_an_import_from_the_same_layer_is_found() -> None:
    assert upward_imports("craready.cra_checks", {"craready.remediation"}) == [
        "craready.remediation"
    ]


def test_modules_of_one_package_may_import_each_other() -> None:
    assert upward_imports("craready.parsers.npm_lock", {"craready.parsers"}) == []
    assert upward_imports("craready.report.render", {"craready.remediation"}) == []
