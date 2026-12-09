"""Checks the network rule (D16, D24): only osv_client.py and kev.py touch the network,
through fetch.py; cli.py may import only fetch.make_client, to create the client; no other
module may import fetch.py.

scanner.py may import httpx only to name the type of the client it passes on (D23); it
sends nothing itself.
"""

import ast
from pathlib import Path

SOURCE = Path(__file__).parent.parent / "src" / "craready"

MAY_IMPORT_FETCH = {"osv_client.py", "kev.py"}
MAY_IMPORT_ONLY_MAKE_CLIENT = {"cli.py"}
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


def fetch_rule_broken(file_name: str, source: str) -> bool:
    imports = imported_modules(source)
    fetch_imports = {m for m in imports if m == "craready.fetch" or m.startswith("craready.fetch.")}
    if not fetch_imports or file_name in MAY_IMPORT_FETCH:
        return False
    if file_name in MAY_IMPORT_ONLY_MAKE_CLIENT:
        # `from craready.fetch import make_client` gives exactly these two entries;
        # `import craready.fetch` or any other name adds something else.
        return fetch_imports != {"craready.fetch", "craready.fetch.make_client"}
    return True


def source_files() -> list[Path]:
    return sorted(SOURCE.rglob("*.py"))


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_fetch_is_imported_only_where_allowed() -> None:
    offenders = [p.name for p in source_files() if fetch_rule_broken(p.name, read(p))]

    assert offenders == []


def test_only_network_modules_import_httpx() -> None:
    offenders = [
        path.name
        for path in source_files()
        if any(m == "httpx" or m.startswith("httpx.") for m in imported_modules(read(path)))
        and path.name not in MAY_IMPORT_HTTPX
    ]

    assert offenders == []


# --- The checks above detect what they should, so passing them means something ---


def test_the_check_sees_real_imports() -> None:
    assert "craready.fetch" in imported_modules(read(SOURCE / "osv_client.py"))
    assert "httpx" in imported_modules(read(SOURCE / "fetch.py"))


def test_cli_may_import_make_client() -> None:
    assert not fetch_rule_broken("cli.py", "from craready.fetch import make_client\n")


def test_cli_may_not_import_anything_else_from_fetch() -> None:
    assert fetch_rule_broken("cli.py", "from craready.fetch import make_client, get_json\n")
    assert fetch_rule_broken("cli.py", "from craready.fetch import post_json\n")
    assert fetch_rule_broken("cli.py", "import craready.fetch\n")


def test_other_modules_may_not_import_fetch_at_all() -> None:
    assert fetch_rule_broken("scanner.py", "from craready.fetch import make_client\n")
    assert fetch_rule_broken("scoring.py", "import craready.fetch\n")
