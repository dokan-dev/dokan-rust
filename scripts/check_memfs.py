#!/usr/bin/env python3
"""Mount the `memfs` example, and use the volume as programs do.

The script needs the Dokany driver, Git and a free drive letter. Git replaces
open files, removes read-only files and maps files into memory.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git(repository: Path, *arguments: str) -> str:
    """Run Git in `repository`, and return its output."""
    identity = ("-c", "user.name=check", "-c", "user.email=check@localhost")
    command = ["git", *identity, "-c", "safe.directory=*", *arguments]
    print("+ git", *arguments, flush=True)
    return subprocess.run(
        command, cwd=repository, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    ).stdout


def expect(condition: bool, message: str) -> None:
    """Stop with `message` if `condition` is false."""
    if not condition:
        raise SystemExit(f"error: {message}")


def use_volume(volume: Path) -> None:
    """Change files on the volume, and check the result."""
    file = volume / "file.txt"
    file.write_bytes(b"content")
    with open(f"{file}:stream", "wb") as stream:
        stream.write(b"alternate")
    expect(file.read_bytes() == b"content", "the stream changed the file")
    expect(Path(f"{file}:stream").read_bytes() == b"alternate", "the stream is wrong")
    file.rename(volume / "renamed.txt")
    names = sorted(entry.name for entry in volume.iterdir())
    expect(names == ["renamed.txt"], f"the volume holds {names}")
    (volume / "renamed.txt").unlink()
    expect(not (volume / "renamed.txt").exists(), "the file still exists")

    repository = volume / "repository"
    repository.mkdir()
    git(repository, "init", "--quiet")
    for number in ("first", "second"):
        (repository / "file.txt").write_text(number * 10_000, encoding="utf-8")
        git(repository, "add", ".")
        git(repository, "commit", "--quiet", "--message", number)
    git(repository, "gc", "--quiet")
    git(repository, "fsck", "--strict")
    count = git(repository, "rev-list", "--count", "HEAD").strip()
    expect(count == "2", f"the repository holds {count} commits")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path, help="the path of memfs.exe")
    parser.add_argument("--mount-point", default="R:")
    options = parser.parse_args()
    volume = Path(f"{options.mount_point}\\")
    expect(not volume.exists(), f"{volume} is in use")

    server = subprocess.Popen(
        [options.program.resolve(), "--mount-point", options.mount_point],
        cwd=ROOT,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    try:
        deadline = time.monotonic() + 30
        while not volume.exists():
            expect(server.poll() is None, "memfs stopped")
            expect(time.monotonic() < deadline, "the volume does not appear")
            time.sleep(0.1)
        use_volume(volume)
        # Ctrl+Break unmounts the volume.
        os.kill(server.pid, signal.CTRL_BREAK_EVENT)
        expect(server.wait(30) == 0, f"memfs returned {server.returncode}")
        expect(not volume.exists(), "the volume is still mounted")
    finally:
        server.kill()
    print("memfs works")
    return 0


if __name__ == "__main__":
    sys.exit(main())
