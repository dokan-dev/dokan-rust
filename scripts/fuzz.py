#!/usr/bin/env python3
"""Run each fuzz test of `crates/dokan-fuzz` for some time.

The tests need Windows for x64, a nightly toolchain, `cargo-fuzz` and the
AddressSanitizer of Visual Studio ("C++ AddressSanitizer" in its installer). The
corpus and the failures stay in `crates/dokan-fuzz`, and Git ignores them.

Run `python scripts/fuzz.py [--seconds 60] [TARGET ...]`. The exit status is 0
when no test fails. To run one failure again:
`python scripts/fuzz.py TARGET --input PATH`.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FUZZ = ROOT / "crates" / "dokan-fuzz"
RUNTIME = "VC/Tools/MSVC/*/bin/Hostx64/x64/clang_rt.asan_dynamic-x86_64.dll"
# A test input is small, and each one must be fast.
LIMITS = ("-max_len=4096", "-timeout=10", "-rss_limit_mb=4096")


def sanitizer_directory() -> str:
    """Return the directory of the newest AddressSanitizer DLL."""
    roots = {os.environ.get(name) for name in ("ProgramFiles", "ProgramFiles(x86)")}
    found = [
        dll
        for root in roots
        if root
        for dll in Path(root, "Microsoft Visual Studio").glob(f"*/*/{RUNTIME}")
    ]
    if not found:
        raise SystemExit("Visual Studio has no AddressSanitizer for x64")
    version = [[int(part) for part in dll.parents[3].name.split(".")] for dll in found]
    return str(found[version.index(max(version))].parent)


def main() -> int:
    """Run the tests and return the exit status."""
    targets = sorted(path.stem for path in (FUZZ / "fuzz_targets").glob("*.rs"))
    parser = argparse.ArgumentParser(description="Run the fuzz tests.")
    parser.add_argument("targets", nargs="*", metavar="TARGET", help=", ".join(targets))
    parser.add_argument("--seconds", type=int, default=60, help="time for each test")
    parser.add_argument("--input", type=Path, help="run only this file")
    options = parser.parse_args()
    if unknown := set(options.targets) - set(targets):
        parser.error(f"unknown test: {', '.join(sorted(unknown))}")
    if options.input and len(options.targets) != 1:
        parser.error("--input needs one TARGET")

    environment = os.environ | {
        "PATH": os.pathsep.join([sanitizer_directory(), os.environ["PATH"]]),
        # LLVM cannot link the instrumentation of the fuzzer with this.
        "CARGO_PROFILE_RELEASE_LTO": "false",
    }
    failed = []
    for target in options.targets or targets:
        command = ["cargo", "+nightly", "fuzz", "run", "--fuzz-dir", str(FUZZ), target]
        if options.input:
            command += [str(options.input.resolve()), "--", *LIMITS]
        else:
            command += ["--", *LIMITS, f"-max_total_time={options.seconds}"]
        print("+", " ".join(command), flush=True)
        if subprocess.run(command, cwd=ROOT, env=environment, check=False).returncode != 0:
            failed.append(target)
    if failed:
        sys.stderr.write(f"failed: {', '.join(failed)}\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
