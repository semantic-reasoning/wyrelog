#!/usr/bin/env python3
"""Check that the meson tests running one GLib test binary partition it.

A GLib test binary is often registered as several meson tests, each
selecting its cases with one -r or -p and any number of -x.  The three
options do not match the same way.  -r and -p match whole path
components: -r /root/fam selects nothing when the cases live under
/root/family/.  -x matches any path that starts with its argument, so
-x /root/session also excludes /root/session-invalid-constructor.
Meson reports a run whose TAP plan is 1..0 as SKIP, so a suite that
selects nothing stays green, and a case dropped by a stray -x leaves no
trace at all (#1670).

Given the build's intro-tests.json, the binary and its committed case
manifest, this check fails when:
- a meson test running the binary selects no case;
- a manifest case is selected by no test and not named by --unselected;
- a case is selected by two tests;
- an --unselected prefix matches no manifest case, or a case some test
  selects;
- a test passes the binary an option this check does not model, or more
  than one -r or -p.

A test counts only when the binary is its command.  One that hands the
binary to another program, such as a wrapper script, selects its cases
itself: list those cases with --unselected.

Each test's selection is what the binary lists for its -r or -p (the
whole listing when it has neither), less the paths that start with one
of its -x arguments: -l honours -r and -p but ignores -x.  The check
never imitates -r or -p; the binary does the matching.

After a clean pass, the check proves on this binary that it can fail:
for each -r or -p value whose last character can be dropped without
naming a component of some case, it drops that character and expects
exactly an empty-suite finding for that test and an uncovered finding
for the cases it selected.

Usage:
  check-glib-test-suites.py INTRO_TESTS_JSON BINARY MANIFEST
                            [--unselected PREFIX]...
  check-glib-test-suites.py --self-test
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Callable, Iterable


LISTED = re.compile(r"^(?:# )?(/\S+)$")
TAP_PLAN = re.compile(r"^1\.\.(\d+)$")
SELECTORS = ("-r", "-p")
VALUED = ("-r", "-p", "-x")
FLAGS = ("--tap",)
SHOWN = 10
TIMEOUT = 25


class CheckError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


@dataclass(frozen=True)
class Suite:
    name: str
    selector: tuple[str, str] | None
    excludes: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    code: str
    subject: str
    cases: frozenset[str]

    def render(self) -> str:
        shown = sorted(self.cases)[:SHOWN]
        more = len(self.cases) - len(shown)
        lines = [f"{self.code}: {self.subject}"]
        lines += [f"  {case}" for case in shown]
        if more > 0:
            lines.append(f"  ... and {more} more")
        return "\n".join(lines)


Lister = Callable[[tuple[str, str] | None], list[str]]


def same_file(a: str, b: str) -> bool:
    return (os.path.normcase(os.path.realpath(a))
            == os.path.normcase(os.path.realpath(b)))


def parse_suite(name: str, args: list[str]) -> Suite:
    selectors: list[tuple[str, str]] = []
    excludes: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in FLAGS:
            i += 1
            continue
        if arg in VALUED:
            if i + 1 >= len(args):
                raise CheckError("E_ARGS", f"{name}: {arg} has no value")
            value = args[i + 1]
            if arg == "-x":
                excludes.append(value)
            else:
                selectors.append((arg, value))
            i += 2
            continue
        raise CheckError(
            "E_ARGS",
            f"{name}: passes {arg!r}, which this check does not model; "
            "teach tools/check-glib-test-suites.py what it selects")
    if len(selectors) > 1:
        raise CheckError(
            "E_SELECTORS",
            f"{name}: more than one -r or -p; GLib prints a TAP plan for "
            "each, and meson rejects the second")
    return Suite(name, selectors[0] if selectors else None,
                 tuple(excludes))


def suites_of(tests: list[dict], binary: str) -> list[Suite]:
    suites = []
    for test in tests:
        cmd = test.get("cmd") or []
        if cmd and same_file(cmd[0], binary):
            suites.append(parse_suite(test["name"], list(cmd[1:])))
    if not suites:
        raise CheckError("E_NO_SUITES",
                         f"no meson test runs {binary} as its command")
    return suites


def parse_listing(text: str, what: str) -> list[str]:
    paths = []
    plan = None
    for line in text.splitlines():
        line = line.rstrip("\r")
        listed = LISTED.match(line)
        if listed:
            paths.append(listed.group(1))
            continue
        planned = TAP_PLAN.match(line)
        if planned and plan is None:
            plan = int(planned.group(1))
    if len(set(paths)) != len(paths):
        raise CheckError("E_LISTING", f"{what} lists a path more than once")
    if plan is not None and plan != len(paths):
        raise CheckError("E_LISTING",
                         f"{what}: plan line says {plan} cases but "
                         f"{len(paths)} paths were listed")
    return paths


def binary_lister(binary: str) -> Lister:
    cache: dict[tuple[str, str] | None, list[str]] = {}

    def lister(selector: tuple[str, str] | None) -> list[str]:
        if selector not in cache:
            args = [binary, "-l", *(selector or ())]
            what = " ".join(args)
            try:
                done = subprocess.run(args, capture_output=True,
                                      encoding="utf-8", errors="replace",
                                      timeout=TIMEOUT, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise CheckError("E_LISTING", f"{what}: {error}") from error
            if done.returncode != 0:
                sys.stderr.write(done.stderr)
                raise CheckError("E_LISTING",
                                 f"{what} exited with status "
                                 f"{done.returncode}")
            cache[selector] = parse_listing(done.stdout, what)
        return cache[selector]

    return lister


def under(case: str, prefix: str) -> bool:
    return case == prefix or case.startswith(prefix + "/")


def check(suites: list[Suite], cases: Iterable[str], lister: Lister,
          unselected: Iterable[str]) -> tuple[list[Finding],
                                              dict[str, frozenset[str]]]:
    cases = frozenset(cases)
    unselected = tuple(unselected)
    findings: list[Finding] = []
    selection: dict[str, frozenset[str]] = {}
    owner: dict[str, list[str]] = {}
    for suite in suites:
        chosen = frozenset(
            case for case in lister(suite.selector)
            if not any(case.startswith(x) for x in suite.excludes))
        selection[suite.name] = chosen
        if not chosen:
            findings.append(Finding("E_EMPTY_SUITE", suite.name,
                                    frozenset()))
        for case in chosen:
            owner.setdefault(case, []).append(suite.name)
    for names in sorted({tuple(sorted(n)) for n in owner.values()
                         if len(n) > 1}):
        shared = frozenset(c for c, n in owner.items()
                           if tuple(sorted(n)) == names)
        findings.append(Finding("E_OVERLAP", " and ".join(names), shared))
    for prefix in unselected:
        matched = frozenset(c for c in cases if under(c, prefix))
        if not matched:
            findings.append(Finding("E_STALE_UNSELECTED", prefix,
                                    frozenset()))
        selected = frozenset(c for c in matched if c in owner)
        if selected:
            findings.append(Finding("E_UNSELECTED_SELECTED", prefix,
                                    selected))
    uncovered = frozenset(
        c for c in cases
        if c not in owner and not any(under(c, p) for p in unselected))
    if uncovered:
        findings.append(Finding("E_UNCOVERED", "cases no test selects",
                                uncovered))
    return findings, selection


def mutate(suite: Suite, cases: Iterable[str]) -> Suite | None:
    """The suite with its -r or -p value one character short, or None
    when that would still name a component of some case."""
    if suite.selector is None:
        return None
    flag, value = suite.selector
    shorter = value[:-1]
    if not shorter or any(under(case, shorter) for case in cases):
        return None
    return Suite(suite.name, (flag, shorter), suite.excludes)


def prove_failure(suites: list[Suite], cases: frozenset[str],
                  lister: Lister, unselected: tuple[str, ...],
                  selection: dict[str, frozenset[str]]) -> int:
    proven = 0
    for index, suite in enumerate(suites):
        mutant = mutate(suite, cases)
        if mutant is None:
            continue
        if mutant == suite:
            raise CheckError("E_MUTATION_INVALID",
                             f"{suite.name}: mutation changed nothing")
        trial = list(suites)
        trial[index] = mutant
        findings, _ = check(trial, cases, lister, unselected)
        expected = {
            Finding("E_EMPTY_SUITE", suite.name, frozenset()),
            Finding("E_UNCOVERED", "cases no test selects",
                    selection[suite.name]),
        }
        if set(findings) != expected or len(findings) != len(expected):
            got = "; ".join(f"{f.code} {f.subject} ({len(f.cases)})"
                            for f in findings) or "no finding"
            raise CheckError(
                "E_MUTATION_SURVIVED",
                f"{suite.name}: {mutant.selector[0]} {mutant.selector[1]} "
                f"gave {got}; this GLib may no longer match -r and -p by "
                "whole components")
        proven += 1
    if not proven:
        raise CheckError("E_MUTATION_INVALID",
                         "no -r or -p value could be shortened to one "
                         "that names no component")
    return proven


def read_manifest(path: Path) -> frozenset[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise CheckError("E_MANIFEST", f"{path}: {error}") from error
    cases = [line for line in lines if line]
    if not cases or not all(case.startswith("/") for case in cases):
        raise CheckError("E_MANIFEST", f"{path} is empty or malformed")
    return frozenset(cases)


def read_tests(path: Path) -> list[dict]:
    try:
        tests = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CheckError("E_INTROSPECT", f"{path}: {error}") from error
    if not isinstance(tests, list):
        raise CheckError("E_INTROSPECT", f"{path} is not a list of tests")
    return tests


def run(tests_path: Path, binary: str, manifest: Path,
        unselected: tuple[str, ...], lister: Lister | None = None) -> int:
    try:
        if lister is None:
            if not os.access(binary, os.X_OK):
                raise CheckError("E_LISTING", f"{binary} is not executable")
            lister = binary_lister(binary)
        suites = suites_of(read_tests(tests_path), binary)
        cases = read_manifest(manifest)
        findings, selection = check(suites, cases, lister, unselected)
        if findings:
            for finding in findings:
                print(finding.render(), file=sys.stderr)
            return 1
        proven = prove_failure(suites, cases, lister, unselected,
                               selection)
    except CheckError as error:
        print(f"check-glib-test-suites: {error}", file=sys.stderr)
        return 1
    chosen = sum(len(s) for s in selection.values())
    print(f"{len(suites)} suites select {chosen} of {len(cases)} cases "
          f"once each, {len(cases) - chosen} left to --unselected; "
          f"{proven} shortened selectors each emptied their suite")
    return 0


# Self-test.

def need(condition: bool) -> None:
    if not condition:
        raise AssertionError("self-test expectation failed")


def expect(code: str | None, action) -> None:
    try:
        action()
    except CheckError as error:
        if error.code != code:
            raise AssertionError(f"expected {code}, got {error}") from error
        return
    if code is not None:
        raise AssertionError(f"expected {code}, got no error")


SELF_BINARY = os.path.join(os.sep, "build", "tests", "test-bin")
SELF_CASES = (
    "/root/family/a",
    "/root/family/b",
    "/root/misc",
    "/root/session/a",
    "/root/session-invalid-constructor",
    "/root/solo",
    "/root/wrapped/a",
)


def fake_lister(cases: Iterable[str]) -> Lister:
    cases = tuple(cases)

    def lister(selector: tuple[str, str] | None) -> list[str]:
        if selector is None:
            return list(cases)
        return [c for c in cases if under(c, selector[1])]

    return lister


def fake_test(name: str, *args: str, command: str = SELF_BINARY) -> dict:
    return {"name": name, "cmd": [command, *args]}


SELF_GOOD = [
    fake_test("catch-all", "--tap", "-x", "/root/family",
              "-x", "/root/session/", "-x", "/root/solo",
              "-x", "/root/wrapped"),
    fake_test("family", "--tap", "-r", "/root/family"),
    fake_test("session", "--tap", "-r", "/root/session"),
    fake_test("solo", "--tap", "-p", "/root/solo"),
    fake_test("wrapper", SELF_BINARY, command="/bin/sh"),
    fake_test("other", "--tap", command="/build/tests/other"),
]


def self_check(tests: list[dict], unselected=("/root/wrapped",),
               cases=SELF_CASES) -> list[Finding]:
    findings, _ = check(suites_of(tests, SELF_BINARY), cases,
                        fake_lister(cases), unselected)
    return findings


def codes(findings: list[Finding]) -> list[str]:
    return sorted(f.code for f in findings)


def replaced(index: int, test: dict) -> list[dict]:
    tests = list(SELF_GOOD)
    tests[index] = test
    return tests


def self_test() -> int:
    # Listings: both GLib forms, framing dropped, plan and duplicates held.
    need(parse_listing("/root/a\n/root/b\n", "x") == ["/root/a", "/root/b"])
    need(parse_listing("TAP version 14\n# random seed: R02S\n"
                       "# Start of root tests\n# /root/a\n"
                       "# End of root tests\n1..1\n", "x") == ["/root/a"])
    need(parse_listing("# Start of root tests\n1..0\n", "x") == [])
    expect("E_LISTING", lambda: parse_listing("# /root/a\n1..2\n", "x"))
    expect("E_LISTING", lambda: parse_listing("/root/a\n/root/a\n", "x"))

    # Arguments.
    need(parse_suite("s", ["--tap", "-r", "/a", "-x", "/a/b"])
         == Suite("s", ("-r", "/a"), ("/a/b",)))
    expect("E_ARGS", lambda: parse_suite("s", ["--tap", "-s", "/a"]))
    expect("E_ARGS", lambda: parse_suite("s", ["--tap", "-r"]))
    expect("E_SELECTORS",
           lambda: parse_suite("s", ["-r", "/a", "-r", "/b"]))
    expect("E_SELECTORS",
           lambda: parse_suite("s", ["-r", "/a", "-p", "/b"]))
    expect("E_NO_SUITES", lambda: suites_of(SELF_GOOD[4:], SELF_BINARY))

    # Only the binary's own tests count; the wrapper and the other
    # binary are ignored, and the wrapped cases are named unselected.
    need([s.name for s in suites_of(SELF_GOOD, SELF_BINARY)]
         == ["catch-all", "family", "session", "solo"])
    need(self_check(SELF_GOOD) == [])

    # -r names a string prefix of a component, not a component.
    found = self_check(replaced(1, fake_test("family", "--tap",
                                             "-r", "/root/fam")))
    need(codes(found) == ["E_EMPTY_SUITE", "E_UNCOVERED"])
    need(Finding("E_UNCOVERED", "cases no test selects",
                 frozenset({"/root/family/a", "/root/family/b"})) in found)

    # -x removes every case its own -r selects.
    found = self_check(replaced(2, fake_test("session", "--tap", "-r",
                                             "/root/session",
                                             "-x", "/root/sess")))
    need(codes(found) == ["E_EMPTY_SUITE", "E_UNCOVERED"])

    # Without its trailing slash, -x drops a sibling of the family.
    found = self_check(replaced(0, fake_test(
        "catch-all", "--tap", "-x", "/root/family", "-x", "/root/session",
        "-x", "/root/solo", "-x", "/root/wrapped")))
    need(found == [Finding("E_UNCOVERED", "cases no test selects",
                           frozenset({"/root/session-invalid-constructor"}))])

    # A case two tests select.
    found = self_check(SELF_GOOD + [fake_test("again", "--tap", "-p",
                                              "/root/solo")])
    need(codes(found) == ["E_OVERLAP"])
    need(found[0].subject == "again and solo")

    # --unselected must stay live and stay unselected.
    need(codes(self_check(SELF_GOOD, ("/root/wrapped", "/root/gone")))
         == ["E_STALE_UNSELECTED"])
    need(codes(self_check(SELF_GOOD, ("/root/wrapped", "/root/solo")))
         == ["E_UNSELECTED_SELECTED"])
    need(codes(self_check(SELF_GOOD, ()))
         == ["E_UNCOVERED"])
    # A prefix matches whole components, as -r does.
    need(codes(self_check(SELF_GOOD, ("/root/wrap",)))
         == ["E_STALE_UNSELECTED", "E_UNCOVERED"])

    # Mutations: shortened only when the result names no component.
    suites = suites_of(SELF_GOOD, SELF_BINARY)
    need(mutate(suites[0], SELF_CASES) is None)
    need(mutate(suites[1], SELF_CASES)
         == Suite("family", ("-r", "/root/famil"), ()))
    need(mutate(Suite("s", ("-r", "/root/sessions"), ()), SELF_CASES)
         is None)
    need(mutate(Suite("s", ("-r", "/"), ()), SELF_CASES) is None)
    lister = fake_lister(SELF_CASES)
    findings, selection = check(suites, SELF_CASES, lister,
                                ("/root/wrapped",))
    need(findings == [])
    need(prove_failure(suites, frozenset(SELF_CASES), lister,
                       ("/root/wrapped",), selection) == 3)

    # A lister that matched string prefixes, as -x does, would let each
    # shortened selector keep its cases: that must fail loudly.
    def prefix_lister(selector):
        if selector is None:
            return list(SELF_CASES)
        return [c for c in SELF_CASES if c.startswith(selector[1])]

    expect("E_MUTATION_SURVIVED",
           lambda: prove_failure(suites, frozenset(SELF_CASES),
                                 prefix_lister, ("/root/wrapped",),
                                 selection))
    # With nothing that can be shortened, there is no proof.
    expect("E_MUTATION_INVALID",
           lambda: prove_failure(suites[:1], frozenset(SELF_CASES), lister,
                                 ("/root/wrapped",), selection))

    # run(): findings and failed listings exit 1, and a clean run exits
    # 0 only after the shortened selectors have emptied their suites.
    def run_with(tests, lister=None, unselected=("/root/wrapped",)):
        with tempfile.TemporaryDirectory() as scratch:
            tests_path = Path(scratch) / "intro-tests.json"
            manifest = Path(scratch) / "cases.paths"
            tests_path.write_text(json.dumps(tests), encoding="utf-8")
            manifest.write_text("".join(c + "\n" for c in SELF_CASES),
                                encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = run(tests_path, SELF_BINARY, manifest, unselected,
                         lister or fake_lister(SELF_CASES))
            return rc, out.getvalue(), err.getvalue()

    rc, out, err = run_with(SELF_GOOD)
    need(rc == 0 and err == "")
    need("3 shortened selectors each emptied their suite" in out)
    rc, out, err = run_with(replaced(1, fake_test("family", "--tap",
                                                  "-r", "/root/fam")))
    need(rc == 1 and out == "")
    need("E_EMPTY_SUITE: family" in err and "E_UNCOVERED" in err)
    # A lister that passes the clean run but lets a shortened selector
    # keep its cases: the run must fail, not report the clean pass.
    def lenient_lister(selector):
        exact = fake_lister(SELF_CASES)(selector)
        return exact or prefix_lister(selector)

    rc, out, err = run_with(SELF_GOOD, lenient_lister)
    need(rc == 1 and out == "" and "E_MUTATION_SURVIVED" in err)

    def failing_lister(selector):
        raise CheckError("E_LISTING", "test-bin -l exited with status 23")

    rc, out, err = run_with(SELF_GOOD, failing_lister)
    need(rc == 1 and out == "" and "E_LISTING" in err)
    # A real program that rejects -l: Python itself, which any host
    # running this self-test has.
    with contextlib.redirect_stderr(io.StringIO()):
        expect("E_LISTING", lambda: binary_lister(sys.executable)(None))

    print("self-test passed")
    return 0


def main() -> int:
    args = sys.argv[1:]
    if args == ["--self-test"]:
        return self_test()
    unselected = []
    positional = []
    i = 0
    while i < len(args):
        if args[i] == "--unselected" and i + 1 < len(args):
            unselected.append(args[i + 1])
            i += 2
            continue
        positional.append(args[i])
        i += 1
    if len(positional) != 3:
        print("usage: check-glib-test-suites.py INTRO_TESTS_JSON BINARY "
              "MANIFEST [--unselected PREFIX]... | --self-test",
              file=sys.stderr)
        return 2
    return run(Path(positional[0]), positional[1], Path(positional[2]),
               tuple(unselected))


if __name__ == "__main__":
    raise SystemExit(main())
