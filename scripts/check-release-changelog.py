#!/usr/bin/env python3
"""Every released package's changelog must cover the workspace crates it is built from.

release-plz lists only commits that touch a package's own directory, unless `changelog_include` names other packages. A released package that omits one of its workspace dependencies gets notes that say nothing about a change that ships in it.
"""

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(path: Path) -> dict[str, object]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def table(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def workspace_crates() -> dict[str, Path]:
    crates: dict[str, Path] = {}
    for manifest in [ROOT / "Cargo.toml", *ROOT.glob("crates/*/Cargo.toml")]:
        name = table(load(manifest).get("package")).get("name")
        if isinstance(name, str):
            crates[name] = manifest
    return crates


def direct_dependencies(manifest: Path, crates: dict[str, Path]) -> set[str]:
    data = load(manifest)
    shared = table(table(data.get("workspace") or load(ROOT / "Cargo.toml").get("workspace")).get("dependencies"))
    sections = [data, *[table(t) for t in table(data.get("target")).values()]]
    found: set[str] = set()
    for section in sections:
        for kind in ("dependencies", "build-dependencies"):
            for key, spec in table(section.get(kind)).items():
                if table(spec).get("workspace") is True:
                    spec = shared.get(key)
                renamed = table(spec).get("package")
                name = renamed if isinstance(renamed, str) else key
                if name in crates and table(spec).get("path") is not None:
                    found.add(name)
    return found


def closure(name: str, crates: dict[str, Path]) -> set[str]:
    seen: set[str] = set()
    queue = [name]
    while queue:
        for dependency in direct_dependencies(crates[queue.pop()], crates):
            if dependency not in seen:
                seen.add(dependency)
                queue.append(dependency)
    seen.discard(name)
    return seen


def main() -> int:
    crates = workspace_crates()
    config = load(ROOT / "release-plz.toml")
    workspace = table(config.get("workspace"))
    packages = config.get("package")
    entries = {str(e["name"]): e for e in packages if isinstance(e, dict)} if isinstance(packages, list) else {}
    failed = False
    for name, manifest in sorted(crates.items()):
        entry = table(entries.get(name))
        released = entry.get("release", workspace.get("release", True))
        tagged = entry.get("git_release_enable", workspace.get("git_release_enable", True))
        if not (released and tagged):
            continue
        included = entry.get("changelog_include")
        have = {str(i) for i in included} if isinstance(included, list) else set()
        want = closure(name, crates)
        if manifest.parent == ROOT:
            want = {d for d in want if not crates[d].is_relative_to(ROOT)}
        if have != want:
            failed = True
            print(f"{name}: changelog_include in release-plz.toml is out of date", file=sys.stderr)
            print(f"  missing: {sorted(want - have)}\n  extra: {sorted(have - want)}", file=sys.stderr)
            print("  changelog_include = [" + ", ".join(f'"{d}"' for d in sorted(want)) + "]", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
