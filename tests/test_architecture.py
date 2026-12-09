"""Checks the network rule: only osv_client.py and kev.py touch the network, via fetch.py.

scanner.py may import httpx only to name the type of the client it passes on (D23); it
sends nothing itself and may not import fetch.py.
"""

import ast
from pathlib import Path

SOURCE = Path(__file__).parent.parent / "src" / "craready"

MAY_IMPORT_FETCH = {"osv_client.py", "kev.py"}
MAY_IMPORT_HTTPX = {"fetch.py", "osv_client.py", "kev.py", "scanner.py"}


def imported_modules(path: Path) -> set[str]:
    """Top-level names of every module `path` imports, e.g. {"httpx", "craready.fetch"}."""
    modules: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
    return modules


def source_files() -> list[Path]:
    return sorted(SOURCE.rglob("*.py"))


def test_only_network_modules_import_fetch() -> None:
    offenders = [
        path.name
        for path in source_files()
        if "craready.fetch" in imported_modules(path) and path.name not in MAY_IMPORT_FETCH
    ]

    assert offenders == []


def test_only_network_modules_import_httpx() -> None:
    offenders = [
        path.name
        for path in source_files()
        if any(m == "httpx" or m.startswith("httpx.") for m in imported_modules(path))
        and path.name not in MAY_IMPORT_HTTPX
    ]

    assert offenders == []


def test_the_check_sees_real_imports() -> None:
    # Guards against the two tests above passing only because nothing is detected.
    assert "craready.fetch" in imported_modules(SOURCE / "osv_client.py")
    assert "httpx" in imported_modules(SOURCE / "fetch.py")
