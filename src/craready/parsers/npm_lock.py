"""Parser for npm `package-lock.json` files, lockfile versions 2 and 3. See decision D2."""

import json
from typing import Any

from craready.models import Component, Ecosystem, ParseResult, ParseWarning
from craready.parsers import ParseError

_SUPPORTED_LOCKFILE_VERSIONS = (2, 3)
_NODE_MODULES = "node_modules/"
_ROOT_DEPENDENCY_KEYS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)


def parse_package_lock(text: str) -> ParseResult:
    """Parse the text of a package-lock.json file into components and warnings.

    Raises ParseError if the file is not valid JSON or not a v2/v3 lockfile.
    """
    packages = _load_packages(text)
    direct_names = _direct_dependency_names(packages.get("", {}))

    components: dict[tuple[str, str], Component] = {}
    warnings: list[ParseWarning] = []

    for path, entry in packages.items():
        result = _parse_entry(path, entry, direct_names)
        if isinstance(result, ParseWarning):
            warnings.append(result)
        elif result is not None:
            _add_component(components, result)

    return ParseResult(components=tuple(components.values()), warnings=tuple(warnings))


def _load_packages(text: str) -> dict[str, Any]:
    """Return the lockfile's `packages` map, or raise ParseError."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise ParseError(f"package-lock.json is not valid JSON: {error}") from error

    if not isinstance(data, dict):
        raise ParseError("package-lock.json must contain a JSON object")

    version = data.get("lockfileVersion")
    if version not in _SUPPORTED_LOCKFILE_VERSIONS:
        raise ParseError(
            f"Unsupported lockfileVersion {version!r}: only versions 2 and 3 are supported. "
            "Regenerate the lockfile with npm 7 or newer."
        )

    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise ParseError("package-lock.json has no 'packages' section")
    return packages


def _direct_dependency_names(root: Any) -> set[str]:
    """Names the project itself depends on, from the root entry (`""`)."""
    if not isinstance(root, dict):
        return set()
    names: set[str] = set()
    for key in _ROOT_DEPENDENCY_KEYS:
        dependencies = root.get(key)
        if isinstance(dependencies, dict):
            names.update(dependencies)
    return names


def _parse_entry(path: str, entry: Any, direct_names: set[str]) -> Component | ParseWarning | None:
    """Turn one `packages` entry into a component, a warning, or nothing (skipped)."""
    if _NODE_MODULES not in path:
        return None  # the project root or a local workspace package, not a third-party one
    if not isinstance(entry, dict):
        return ParseWarning(None, f"Skipped {path}: entry is not a JSON object")
    if entry.get("link"):
        return None  # a symlink to a local workspace package

    version = entry.get("version")
    if not isinstance(version, str) or not version:
        return ParseWarning(None, f"Skipped {path}: no version recorded")

    installed_name = path.rsplit(_NODE_MODULES, 1)[1]
    is_top_level = path == _NODE_MODULES + installed_name
    return Component(
        # An alias (`npm install foo@npm:bar`) is installed as "foo" but really is "bar".
        name=entry.get("name") or installed_name,
        version=version,
        ecosystem=Ecosystem.NPM,
        is_direct=is_top_level and installed_name in direct_names,
    )


def _add_component(components: dict[tuple[str, str], Component], new: Component) -> None:
    """Add a component once per name and version; it is direct if any copy is direct."""
    key = (new.name, new.version or "")
    existing = components.get(key)
    if existing is None or (new.is_direct and not existing.is_direct):
        components[key] = new
