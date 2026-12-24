#!/usr/bin/env python3
"""Check that wyctl carries the token-file fault hook only when asked to.

usage: check-wyctl-token-file-fault-build.py present|absent WYCTL OBJDIR
                                             [--no-run]
       check-wyctl-token-file-fault-build.py --self-test

`absent` is the release check (#1559): a wyctl built without
enable_fault_injection must hold no symbol, name or message of the hook, and
must refuse its flags. `present` runs the same search on an
enable_fault_injection build and must find every one of them, so `absent`
cannot pass because the search looks for something that no longer exists.

OBJDIR is wyctl's private object directory. The objects are searched as well
as the executable because a Windows executable does not carry its symbol
names. --no-run leaves out the part that runs WYCTL, for cross builds.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

FLAG = "--fault-inject-token-file"
# A symbol prefix, the flags' names, a fault point's name and the warning.
NEEDLES = (
    b"wyctl_token_file_fault",
    b"fault-inject-token-file",
    b"cleanup-enoent",
    b"fault injection ARMED",
)
TOKEN_FILE_OBJECT = "wyctl-token-file.c."
MAIN_OBJECT = "wyctl.c."


class CheckError(Exception):
    pass


def built_files(wyctl: Path, objdir: Path) -> list[Path]:
    """The executable and its objects; both named objects must be there."""
    if not wyctl.is_file():
        raise CheckError(f"no wyctl executable at {wyctl}")
    objects = sorted(path for path in objdir.glob("*")
                     if path.suffix in (".o", ".obj"))
    for name in (TOKEN_FILE_OBJECT, MAIN_OBJECT):
        if not any(name in path.name for path in objects):
            raise CheckError(f"no *{name}o[bj] object in {objdir}, so its "
                             "symbols cannot be checked")
    return [wyctl] + objects


def check_contents(mode: str, wyctl: Path, objdir: Path) -> None:
    contents = {path: path.read_bytes()
                for path in built_files(wyctl, objdir)}
    for needle in NEEDLES:
        holders = [path.name for path, data in contents.items()
                   if needle in data]
        if mode == "absent" and holders:
            raise CheckError(f"built without enable_fault_injection, but "
                             f"{needle.decode()!r} is in {', '.join(holders)}")
        if mode == "present" and not holders:
            raise CheckError(f"{needle.decode()!r} is in neither wyctl nor its "
                             "objects, so the release check would search for "
                             "something that does not exist")


def run_wyctl(wyctl: Path, *args: str) -> tuple[int, str]:
    env = dict(os.environ, LC_ALL="C", LANGUAGE="C",
               WYCTL_DISABLE_GSETTINGS="1")
    result = subprocess.run([str(wyctl), *args], env=env, timeout=30,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    return result.returncode, result.stdout.decode("utf-8", "replace")


def expect_run(wyctl: Path, args: tuple[str, ...], status: int,
               text: str) -> None:
    actual, output = run_wyctl(wyctl, *args)
    if actual != status or text not in output:
        raise CheckError(f"wyctl {' '.join(args)}: expected exit {status} and "
                         f"{text!r}, got exit {actual} and {output!r}")


def check_flags(mode: str, wyctl: Path) -> None:
    if mode == "absent":
        for flag in (f"{FLAG}=rename", f"{FLAG}-skip=1"):
            expect_run(wyctl, (flag, "--version"), 2, "Unknown option")
        return
    invalid = f"invalid {FLAG} value"
    expect_run(wyctl, (f"{FLAG}=rename", "--version"), 0,
               "fault injection ARMED")
    expect_run(wyctl, (f"{FLAG}-skip=1", "--version"), 0, "")
    expect_run(wyctl, (f"{FLAG}=bogus", "--version"), 2, invalid)
    # Nothing on Windows flushes the directory, so arming these would
    # silently test nothing there.
    for name in ("dir-sync", "dir-close"):
        if os.name == "nt":
            expect_run(wyctl, (f"{FLAG}={name}", "--version"), 2, invalid)
        else:
            expect_run(wyctl, (f"{FLAG}={name}", "--version"), 0,
                       "fault injection ARMED")


def self_test() -> None:
    def rejected(mode: str, wyctl: Path, objdir: Path) -> bool:
        try:
            check_contents(mode, wyctl, objdir)
        except CheckError:
            return True
        return False

    def expect(condition: bool, what: str) -> None:
        if not condition:
            raise CheckError(f"self-test: {what}")

    with tempfile.TemporaryDirectory() as tmp:
        for suffix in ("o", "obj"):
            root = Path(tmp) / suffix
            objdir = root / "wyctl.p"
            objdir.mkdir(parents=True)
            wyctl = root / "wyctl"
            token = objdir / f"wyctl_wyctl-token-file.c.{suffix}"
            main_object = objdir / f"wyctl_wyctl.c.{suffix}"
            expect(rejected("absent", wyctl, objdir), "missing wyctl passed")
            wyctl.write_bytes(b"clean")
            expect(rejected("absent", wyctl, objdir), "no objects passed")
            main_object.write_bytes(b"clean")
            expect(rejected("absent", wyctl, objdir),
                   "missing token-file object passed")
            token.write_bytes(b"clean")
            expect(not rejected("absent", wyctl, objdir), "clean build failed")
            expect(rejected("present", wyctl, objdir),
                   "clean build passed as a fault build")
            for path in (wyctl, token, main_object):
                for needle in NEEDLES:
                    path.write_bytes(b"\0x" + needle + b"y\0")
                    expect(rejected("absent", wyctl, objdir),
                           f"{needle!r} in {path.name} passed")
                    path.write_bytes(b"clean")
            for missing in NEEDLES:
                token.write_bytes(b"\0".join(needle for needle in NEEDLES
                                             if needle != missing))
                expect(rejected("present", wyctl, objdir),
                       f"present passed without {missing!r}")
            token.write_bytes(b"\0".join(NEEDLES))
            expect(not rejected("present", wyctl, objdir),
                   "fault build failed")


def main(argv: list[str]) -> int:
    try:
        if argv[1:] == ["--self-test"]:
            self_test()
            print("wyctl token-file fault build check self-test passed")
            return 0
        args = [arg for arg in argv[1:] if arg != "--no-run"]
        if len(args) != 3 or args[0] not in ("present", "absent"):
            print(__doc__, file=sys.stderr)
            return 2
        mode, wyctl, objdir = args[0], Path(args[1]), Path(args[2])
        check_contents(mode, wyctl, objdir)
        if "--no-run" not in argv:
            check_flags(mode, wyctl)
    except CheckError as error:
        print(f"check-wyctl-token-file-fault-build: {error}", file=sys.stderr)
        return 1
    print(f"wyctl token-file fault hook is {mode}, as configured")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
