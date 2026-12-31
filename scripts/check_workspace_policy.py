#!/usr/bin/env python3
"""Check the rules of the workspace that the compiler does not check.

1. Each package inherits the keys of `INHERITED_KEYS` and the lints of the
   workspace, and takes each dependency from `[workspace.dependencies]`.
2. A package for crates.io holds a README and the license of the repository.
3. The root `Cargo.toml` sets each lint of `REQUIRED_LINTS` to `warn`. A denied
   lint could break the build of a dependent.
4. Each Rust file has at most `MAX_LINES` lines, except generated files.
5. No Rust file re-exports with a glob, except the generated bindings.
6. No Rust file takes code from a path (`#[path = "..."]` or `include!`).
7. The name of each program, test, benchmark and example is in kebab case.
8. A part of module `foo` is in `foo/bar.rs`, not in `foo_bar.rs` beside `foo.rs`.

Run `python scripts/check_workspace_policy.py`. The exit status is 0 when each
rule holds. `--self-test` runs the checks over planted violations instead.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INHERITED_KEYS = ("version", "authors", "edition", "rust-version", "repository", "license")
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
MAX_LINES = 1000
GENERATED = frozenset({"crates/dokan-sys/src/bindings.rs"})
GENERATED_REEXPORT = ("crates/dokan-sys/src/lib.rs", "pub use bindings::*;")
GLOB_REEXPORT = re.compile(r"^[ \t]*pub use [^;]*\*[^;]*;", re.MULTILINE)
CODE_FROM_PATH = re.compile(r"^\s*(?:#\[path\b|(?:\w+::)*include!)", re.MULTILINE)
KEBAB_CASE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
NAMED_TARGETS = frozenset({"bin", "test", "bench", "example"})
REQUIRED_LINTS: dict[str, tuple[str, ...]] = {
    "rust": (
        "unused",
        "nonstandard_style",
        "rust_2018_idioms",
        "future_incompatible",
        "missing_debug_implementations",
        "missing_docs",
        "unsafe_code",
    ),
    "clippy": (
        "all",
        "pedantic",
        "allow_attributes",
        "allow_attributes_without_reason",
        "mod_module_files",
        "undocumented_unsafe_blocks",
    ),
}


def run(*command: str) -> str:
    """Run `command` in the repository root and return its standard output."""
    completed = subprocess.run(
        command, cwd=ROOT, check=False, capture_output=True, encoding="utf-8"
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr)
        raise SystemExit(1)
    return completed.stdout


def rust_sources() -> dict[str, str]:
    """Return the text of each Rust file that git tracks or does not ignore."""
    listed = run("git", "ls-files", "-z", "-co", "--exclude-standard", "*.rs")
    paths = sorted({path for path in listed.split("\0") if path})
    return {
        path: (ROOT / path).read_text(encoding="utf-8")
        for path in paths
        if (ROOT / path).is_file()
    }


def dependencies(manifest: dict) -> Iterator[tuple[str, str, object]]:
    """Yield the table, the name and the value of each dependency."""
    for scope in (manifest, *manifest.get("target", {}).values()):
        for table in DEPENDENCY_TABLES:
            for name, value in scope.get(table, {}).items():
                yield table, name, value


def check_manifest(path: str, manifest: dict) -> Iterator[str]:
    """Yield the violations of rule 1."""
    for key in INHERITED_KEYS:
        if manifest.get("package", {}).get(key) != {"workspace": True}:
            yield f"{path}: `{key}` is not `{key}.workspace = true`"
    if manifest.get("lints") != {"workspace": True}:
        yield f"{path}: `[lints]` is not `workspace = true`"
    for table, name, value in dependencies(manifest):
        if not (isinstance(value, dict) and value.get("workspace") is True):
            yield f"{path}: `{name}` of [{table}] does not come from the workspace"


def check_files(path: str, files: dict[str, str | None], license_text: str) -> Iterator[str]:
    """Yield the violations of rule 2 for a package that is published."""
    if files.get("LICENSE") != license_text:
        yield f"{path}: LICENSE is missing or differs from that of the repository"
    if not files.get("README.md"):
        yield f"{path}: README.md is missing"


def check_lints(root_manifest: dict) -> Iterator[str]:
    """Yield the violations of rule 3."""
    tables = root_manifest.get("workspace", {}).get("lints", {})
    for table, lints in REQUIRED_LINTS.items():
        for lint in lints:
            value = tables.get(table, {}).get(lint)
            level = value.get("level") if isinstance(value, dict) else value
            if level != "warn":
                yield f"Cargo.toml: [workspace.lints.{table}] sets `{lint}` to {level!r}, not `warn`"


def check_sources(sources: dict[str, str]) -> Iterator[str]:
    """Yield the violations of rules 4 to 6."""
    for path, text in sources.items():
        lines = len(text.splitlines())
        if lines > MAX_LINES and path not in GENERATED:
            yield f"{path}: {lines} lines, more than {MAX_LINES}; split it by topic"
        for pattern, message in (
            (GLOB_REEXPORT, "a glob re-export; name each item"),
            (CODE_FROM_PATH, "code from a path; use a plain `mod`"),
        ):
            for match in pattern.finditer(text):
                if (path, match.group().strip()) != GENERATED_REEXPORT:
                    line = text.count("\n", 0, match.start()) + 1
                    yield f"{path}:{line}: {message}"


def check_modules(paths: Iterable[str]) -> Iterator[str]:
    """Yield the violations of rule 8."""
    modules = {path.removesuffix(".rs") for path in paths}
    for module in sorted(modules):
        directory, _, name = module.rpartition("/")
        words = name.split("_")
        for end in range(1, len(words)):
            parent = "_".join(words[:end])
            if f"{directory}/{parent}" in modules:
                part = "_".join(words[end:])
                yield f"{module}.rs: a part of `{parent}`; move it to `{parent}/{part}.rs`"


def check_targets(targets: Iterable[str]) -> Iterator[str]:
    """Yield the violations of rule 7."""
    for name in targets:
        if not KEBAB_CASE.fullmatch(name):
            yield f"target `{name}`: the name is not in kebab case"


def check_workspace() -> Iterator[str]:
    """Yield each violation of the workspace."""
    metadata = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"))
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    for package in metadata["packages"]:
        manifest = Path(package["manifest_path"]).resolve()
        path = manifest.relative_to(ROOT).as_posix()
        yield from check_manifest(path, tomllib.loads(manifest.read_text(encoding="utf-8")))
        # `publish` is an empty list for `publish = false`.
        if package["publish"] is None:
            files = {
                name: file.read_text(encoding="utf-8") if file.is_file() else None
                for name in ("LICENSE", "README.md")
                for file in [manifest.with_name(name)]
            }
            yield from check_files(path, files, license_text)
        yield from check_targets(
            target["name"]
            for target in package["targets"]
            if NAMED_TARGETS.intersection(target["kind"])
        )
    yield from check_lints(tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8")))
    sources = rust_sources()
    yield from check_sources(sources)
    yield from check_modules(sources)


def self_test() -> int:
    """Run each check over planted violations and return the exit status."""
    lints = {table: dict.fromkeys(names, "warn") for table, names in REQUIRED_LINTS.items()}
    lints["rust"]["unused"] = {"level": "warn", "priority": -1}
    lints["rust"]["missing_docs"] = "deny"
    del lints["clippy"]["pedantic"]
    sources = {
        "long.rs": "\n" * (MAX_LINES + 1),
        "full.rs": "\n" * MAX_LINES,
        "glob.rs": "use a::*;\npub(crate) use b::*;\npub use c::*;\npub use d::{\n    e::*,\n};\n",
        "path.rs": '#[path = "b/c.rs"]\nmod c;\ninclude!("d.rs");\nlet e = include_str!("e");\n',
        GENERATED_REEXPORT[0]: f"{GENERATED_REEXPORT[1]}\n",
        next(iter(GENERATED)): "\n" * (MAX_LINES + 1),
    }
    bare = {"target": {"cfg(windows)": {"dependencies": {"windows-sys": "1"}}}}
    found = {
        "manifest": (list(check_manifest("a", bare)), len(INHERITED_KEYS) + 2),
        "files": (list(check_files("a", {"LICENSE": "x", "README.md": None}, "y")), 2),
        "lints": (list(check_lints({"workspace": {"lints": lints}})), 2),
        "sources": (list(check_sources(sources)), 5),
        "modules": (list(check_modules(["a/b.rs", "a/b_c.rs", "a/bd_e.rs", "f/b_c.rs"])), 1),
        "targets": (list(check_targets(["driver", "api-inputs", "api_inputs", "Shell"])), 2),
    }
    failed = [name for name, (violations, count) in found.items() if len(violations) != count]
    for name in failed:
        violations, count = found[name]
        sys.stderr.write(f"self-test: {name}: expected {count} violations, found {violations}\n")
    if not failed:
        print("self-test: every planted violation was found")
    return 1 if failed else 0


def main(arguments: list[str]) -> int:
    """Run the checks and return the exit status."""
    if arguments == ["--self-test"]:
        return self_test()
    if arguments:
        sys.stderr.write("usage: check_workspace_policy.py [--self-test]\n")
        return 1
    violations = list(check_workspace())
    for violation in violations:
        sys.stderr.write(f"{violation}\n")
    if not violations:
        print("workspace policy: every rule holds")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
