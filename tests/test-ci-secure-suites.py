#!/usr/bin/env python3
"""Guard that POSIX CI runs every test a secure-bridge build registers.

Secure-bridge tests exist only in a build configured with
enable_secure_duckdb_bridge=enabled, and no POSIX CI job runs
"--suite wyrelog" in such a build: each secure step names its tests.  A
test registered under the secure gate and named by no step therefore runs
nowhere, and nothing fails.  Seven did (#1303):
fact-offline-restore-stage-metadata, fact-offline-restore-stage-replay,
fact-restore-replay-provider-parity, secure-duckdb-artifact-contract,
exit-status-nested-lambda, exit-status-nested-lambda-outer-mutation, and
fact-provisioning-construct, which only the Windows job named.

For every test('<name>' that tests/meson.build registers inside a
secure-gated if block, and not inside a Windows-only block, the name must
be an argument of a "meson test" command in a POSIX job (one whose
runs-on or matrix names an ubuntu or macos runner) of both ci-pr.yml and
ci-main.yml, or sit in ALLOWED with a reason.  A step gated on
runner.os == 'Windows' does not count, nor do comments, step names, a
"meson test" that does not start its shell command, or the value of an
option such as --suite or -C.  Continued lines are joined on both sides.

The guard fails closed: a mention of enable_secure_duckdb_bridge it cannot
classify, an else or elif after a negated secure term, or a test() with no
literal name inside a secure block is an error, not a guess.

Out of scope: the Windows secure leg.  Tests registered under a
Windows-only condition, and whether the Windows job names every secure
test, are not checked here.
"""

from __future__ import annotations

from pathlib import Path
import re
import shlex
import sys


MESON_BUILD = "tests/meson.build"
WORKFLOWS = (".github/workflows/ci-pr.yml", ".github/workflows/ci-main.yml")

# name -> why no POSIX CI step names it.  Entries must stay live: a name
# that is no longer secure-gated, or that a POSIX step now runs, fails.
ALLOWED: dict[str, str] = {}

SECURE_TERM = re.compile(
    r"(not\s+)?(?:get_option\(\s*'enable_secure_duckdb_bridge'\s*\)"
    r"|enable_secure_duckdb_bridge_opt)\.enabled\(\)")
WINDOWS_TERM = re.compile(r"host_machine\.system\(\)\s*==\s*'windows'")
TEST_CALL = re.compile(r"(?<![\w.])test\(\s*('([^']+)')?")
POSIX_RUNNER = re.compile(r"ubuntu|macos", re.IGNORECASE)
WINDOWS_STEP = re.compile(r"runner\.os\s*==\s*'Windows'")
OPTIONS_WITH_VALUE = frozenset((
    "-C", "-t", "--suite", "--no-suite", "--logbase", "--setup",
    "--num-processes", "--timeout-multiplier", "--test-args", "--wrapper",
    "--wrap", "--repeat", "--maxfail", "--gdb-path",
))


class ContractError(AssertionError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


def fail(code: str, detail: str) -> None:
    raise ContractError(code, detail)


def strip_meson_comment(line: str) -> str:
    quoted = False
    for index, char in enumerate(line):
        if char == "'":
            quoted = not quoted
        elif char == "#" and not quoted:
            return line[:index]
    return line


def meson_logical_lines(text: str) -> list[str]:
    """Join backslash continuations and lines inside open brackets."""
    lines: list[str] = []
    pending = ""
    depth = 0
    for raw in text.splitlines():
        line = strip_meson_comment(raw).rstrip()
        continued = line.endswith("\\")
        if continued:
            line = line[:-1]
        quoted = False
        for char in line:
            if char == "'":
                quoted = not quoted
            elif not quoted and char in "([":
                depth += 1
            elif not quoted and char in ")]":
                depth -= 1
        pending = f"{pending} {line.strip()}" if pending else line.strip()
        if continued or depth > 0:
            continue
        lines.append(pending)
        pending = ""
        depth = 0
    if pending:
        lines.append(pending)
    return lines


def check_mentions(line: str, is_condition: bool) -> None:
    """Every secure-bridge mention must be a term the parser classifies."""
    # A leftover get_option('enable_secure_duckdb_bridge') is unclassified;
    # any other string literal naming the option is only text.
    residue = re.sub(r"get_option\(\s*'enable_secure_duckdb_bridge'\s*\)",
                     "enable_secure_duckdb_bridge", SECURE_TERM.sub("", line))
    residue = re.sub(r"'[^']*'", "''", residue)
    if "enable_secure_duckdb_bridge" in residue:
        fail("E_GATE_UNCLASSIFIED", f"unclassified secure-bridge mention in "
             f"{line!r}; only get_option(...).enabled() and "
             "enable_secure_duckdb_bridge_opt.enabled() in an if or elif "
             "are understood")
    if SECURE_TERM.search(line) and not is_condition:
        fail("E_GATE_UNCLASSIFIED", f"secure term outside an if or elif "
             f"condition in {line!r}")
    if SECURE_TERM.search(line) and re.search(r"\bnot\s*\(", line):
        fail("E_GATE_UNCLASSIFIED", f"secure term under 'not (' in "
             f"{line!r}")


def classify(condition: str) -> dict[str, bool]:
    terms = SECURE_TERM.findall(condition)
    positive = any(not negated for negated in terms)
    has_or = re.search(r"\bor\b", condition) is not None
    if positive and has_or:
        fail("E_GATE_AMBIGUOUS", f"secure term under 'or' in {condition!r};"
             " teach the guard whether this block is secure-gated")
    return {
        "secure": positive,
        "windows": bool(WINDOWS_TERM.search(condition)) and not has_or,
        "negated": any(terms) and not positive,
    }


def secure_tests(meson: str) -> list[str]:
    """Names of secure-gated tests outside any Windows-only block."""
    stack: list[dict[str, bool]] = []
    names: list[str] = []
    for line in meson_logical_lines(meson):
        keyword = re.match(r"(if|elif|else|endif)\b(.*)", line)
        word = keyword.group(1) if keyword else ""
        check_mentions(line, word in ("if", "elif"))
        if word == "if":
            stack.append(classify(keyword.group(2).strip()))
            continue
        if word:
            if not stack:
                fail("E_MESON_NESTING", f"{word} outside an if block")
            if word == "endif":
                stack.pop()
                continue
            if stack[-1]["negated"]:
                fail("E_GATE_UNCLASSIFIED", f"{word} after a negated secure "
                     "term; its branch may be secure-gated")
            if word == "elif":
                stack[-1] = classify(keyword.group(2).strip())
            else:
                stack[-1] = {"secure": False, "windows": False,
                             "negated": False}
            continue
        if not any(frame["secure"] for frame in stack):
            continue
        for call in TEST_CALL.finditer(line):
            if call.group(2) is None:
                fail("E_TEST_NAME", f"secure-gated test() without a literal "
                     f"name in {line!r}")
            if not any(frame["windows"] for frame in stack):
                names.append(call.group(2))
    if stack:
        fail("E_MESON_NESTING", f"{len(stack)} if block(s) left open")
    return names


def workflow_jobs(workflow: str) -> list[tuple[str, str]]:
    start = re.search(r"(?m)^jobs:\s*$", workflow)
    if start is None:
        fail("E_WORKFLOW", "no top-level jobs: mapping")
    body = workflow[start.end():]
    heads = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", body))
    return [(head.group(1),
             body[head.start():heads[index + 1].start()
                  if index + 1 < len(heads) else len(body)])
            for index, head in enumerate(heads)]


def job_is_posix(job: str) -> bool:
    runs_on = re.search(r"(?m)^    runs-on:\s*(.+?)\s*$", job)
    if runs_on is None:
        return False
    values = [runs_on.group(1)]
    for key in re.findall(r"matrix\.([A-Za-z0-9_-]+)", runs_on.group(1)):
        values += re.findall(
            rf"(?m)^\s+(?:-\s+)?{re.escape(key)}:\s*(.+?)\s*$", job)
    return any(POSIX_RUNNER.search(value) for value in values)


def job_steps(job: str) -> list[str]:
    heads = [match.start() for match in re.finditer(r"(?m)^      - ", job)]
    return [job[start:heads[index + 1] if index + 1 < len(heads)
                else len(job)]
            for index, start in enumerate(heads)]


def shell_commands(step: str) -> list[str]:
    """Logical shell commands; a comment line ends a pending one."""
    commands: list[str] = []
    pending = ""
    for raw in step.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            if pending:
                commands.append(pending)
                pending = ""
            continue
        continued = stripped.endswith("\\")
        if continued:
            stripped = stripped[:-1]
        pending = f"{pending} {stripped}" if pending else stripped
        if continued:
            continue
        commands.append(pending)
        pending = ""
    if pending:
        commands.append(pending)
    return commands


def meson_test_names(command: str) -> set[str]:
    """Positional arguments of each "meson test" that starts a command."""
    names: set[str] = set()
    if re.match(r"(?:-\s+)?name\s*:", command):
        return names
    command = re.sub(r"^(?:-\s+)?run\s*:\s*\|?", "", command)
    for segment in re.split(r"&&|\|\||;|\|", command):
        segment = re.sub(r"^\s*(?:\(\s*|(?:then|do|else|!)\s+)*", "",
                         segment)
        if not re.match(r"meson\s+test\b", segment):
            continue
        try:
            words = shlex.split(segment, comments=True)[2:]
        except ValueError as error:
            fail("E_WORKFLOW", f"cannot split {segment!r}: {error}")
        skip = False
        for word in words:
            if skip:
                skip = False
            elif word in OPTIONS_WITH_VALUE:
                skip = True
            elif not word.startswith("-"):
                names.add(word)
    return names


def posix_test_names(workflow: str) -> set[str]:
    names: set[str] = set()
    for _, job in workflow_jobs(workflow):
        if not job_is_posix(job):
            continue
        for step in job_steps(job):
            gate = re.search(r"(?m)^        if:\s*(.+?)\s*$", step)
            if gate and WINDOWS_STEP.search(gate.group(1)):
                continue
            for command in shell_commands(step):
                names |= meson_test_names(command)
    return names


def check_contract(sources: dict[str, str]) -> None:
    names = secure_tests(sources[MESON_BUILD])
    if not names:
        fail("E_NO_SECURE_TESTS", f"{MESON_BUILD}: no secure-gated test() "
             "found; the gate spelling changed")
    registered = set(names)
    for name, reason in ALLOWED.items():
        if not reason.strip():
            fail("E_ALLOW_REASON", f"{name}: allow-list entry has no reason")
        if name not in registered:
            fail("E_ALLOW_STALE", f"{name}: allow-listed but not registered "
                 "under a secure gate outside a Windows-only block")
    for path in WORKFLOWS:
        run = posix_test_names(sources[path])
        missing = sorted(name for name in registered
                         if name not in run and name not in ALLOWED)
        if missing:
            fail("E_UNRUN", f"{path}: secure-gated tests named by no "
                 f"'meson test' in a POSIX job: {', '.join(missing)}")
        for name in ALLOWED:
            if name in run:
                fail("E_ALLOW_STALE", f"{path}: {name} is allow-listed but "
                     "a POSIX step runs it; drop the entry")


def load_sources(root: Path) -> dict[str, str]:
    return {
        path: (root / path).read_text(encoding="utf-8")
        for path in (MESON_BUILD,) + WORKFLOWS
    }


MESON_FIXTURE = """\
test('ungated', exe)
if enable_secure_duckdb_bridge_opt.enabled() and \\
    get_option('duckdb_source') == 'subproject'
  test('alpha', exe)
endif
if get_option('enable_fact_store').allowed() and \\
    get_option('enable_secure_duckdb_bridge').enabled()
  if host_machine.system() == 'darwin'
    test('beta',
      exe)
  else
    test('gamma', exe)
  endif
  if host_machine.system() == 'windows'
    test('wincase', exe)
  endif
endif
if get_option('enable_secure_duckdb_bridge').enabled() and """ \
    """host_machine.system() != 'windows'
  test('delta', exe)
endif
if host_machine.system() == 'linux' and \\
    not enable_secure_duckdb_bridge_opt.enabled()
  test('offbridge', exe)
endif
error('needs enable_secure_duckdb_bridge=enabled')
"""

WORKFLOW_FIXTURE = """\
jobs:
  build-posix:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
          - os: macos-latest
    steps:
      - name: Test alpha beta gamma delta secure
        run: |
          # meson test -C b epsilon
          meson test -C b --no-rebuild \\
            alpha beta \\
            gamma delta \\
            --print-errorlogs
      - name: Tail
        run: meson test -C b --suite wyrelog
  build-windows:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        include:
          - runner: windows-2025
    steps:
      - name: Test windows
        run: |
          meson test -C builddir wincase epsilon
"""

EPSILON = ("if enable_secure_duckdb_bridge_opt.enabled()\n"
           "  test('epsilon', exe)\nendif\n")
TAIL = "        run: meson test -C b --suite wyrelog\n"


def self_test(root: Path) -> None:
    check_contract(load_sources(root))

    gated = secure_tests(MESON_FIXTURE)
    if gated != ["alpha", "beta", "gamma", "delta"]:
        raise AssertionError(f"self-test: gated names {gated}")

    def sources(meson: str, pr: str,
                main: str | None = None) -> dict[str, str]:
        return {MESON_BUILD: meson, WORKFLOWS[0]: pr,
                WORKFLOWS[1]: pr if main is None else main}

    def expect(case: dict[str, str], code: str | None, label: str,
               needle: str | None = None) -> None:
        try:
            check_contract(case)
        except ContractError as error:
            if error.code != code:
                raise AssertionError(
                    f"{label}: expected {code}, got {error}") from error
            if needle is not None and needle not in str(error):
                raise AssertionError(
                    f"{label}: {needle!r} not in {error}") from error
            return
        if code is not None:
            raise AssertionError(f"{label}: expected {code}, accepted")

    def tail(command: str) -> str:
        return WORKFLOW_FIXTURE.replace(TAIL, f"        run: {command}\n")

    base = WORKFLOW_FIXTURE
    with_epsilon = MESON_FIXTURE + EPSILON
    expect(sources(MESON_FIXTURE, base), None, "baseline")
    expect(sources(MESON_FIXTURE, base.replace(" delta", "")),
           "E_UNRUN", "compound gate, name missing")
    expect(sources(MESON_FIXTURE, base.replace("alpha beta", "beta")),
           "E_UNRUN", "two-line condition, name missing")
    expect(sources(with_epsilon, base),
           "E_UNRUN", "name only in a comment and a Windows job",
           "epsilon")
    expect(sources(with_epsilon, base.replace("Test alpha",
                                              "Test epsilon alpha")),
           "E_UNRUN", "name only in a step name")
    expect(sources(MESON_FIXTURE, base.replace(
               "            alpha beta \\\n", "            alpha beta\n")),
           "E_UNRUN", "broken continuation drops later names")
    expect(sources(with_epsilon, tail("meson test -C b epsilon")),
           None, "name in a POSIX command")
    expect(sources(with_epsilon, tail("meson test -C b epsilon"), base),
           "E_UNRUN", "name only in ci-pr.yml", WORKFLOWS[1])
    expect(sources(with_epsilon, base, tail("meson test -C b epsilon")),
           "E_UNRUN", "name only in ci-main.yml", WORKFLOWS[0])
    gated_step = WORKFLOW_FIXTURE.replace(
        TAIL, "        if: runner.os == 'Windows'\n"
        "        run: meson test -C b epsilon\n")
    expect(sources(with_epsilon, gated_step),
           "E_UNRUN", "name only in a Windows-gated POSIX step")
    for command in ("echo meson test epsilon",
                    "meson test --suite epsilon",
                    "meson test --logbase epsilon alpha",
                    "meson test -C epsilon",
                    "meson test --timeout-multiplier epsilon",
                    "meson test --no-rebuild # epsilon"):
        expect(sources(with_epsilon, tail(command)),
               "E_UNRUN", f"not a test name: {command!r}")
    expect(sources(with_epsilon, tail("true && meson test -C b epsilon")),
           None, "meson test after &&")
    comment_breaks = WORKFLOW_FIXTURE.replace(
        TAIL, "        run: |\n          meson test -C b \\\n"
        "          # a comment ends the command\n"
        "            epsilon\n")
    expect(sources(with_epsilon, comment_breaks),
           "E_UNRUN", "comment line inside a continued command")
    expect(sources(MESON_FIXTURE.replace(" and \\\n    get_option("
                                         "'duckdb_source')",
                                         " or \\\n    get_option("
                                         "'duckdb_source')"), base),
           "E_GATE_AMBIGUOUS", "secure term under or")
    expect(sources("test('x', exe)\n", base),
           "E_NO_SECURE_TESTS", "gate spelling lost")
    for label, meson in (
            ("assignment alias",
             "secure = enable_secure_duckdb_bridge_opt\n"),
            ("assigned term",
             "secure = enable_secure_duckdb_bridge_opt.enabled()\n"),
            (".allowed()",
             "if get_option('enable_secure_duckdb_bridge').allowed()\n"
             "  test('epsilon', exe)\nendif\n"),
            (".disabled()",
             "if enable_secure_duckdb_bridge_opt.disabled()\n"
             "  test('epsilon', exe)\nendif\n"),
            ("not (",
             "if not (enable_secure_duckdb_bridge_opt.enabled())\n"
             "  test('epsilon', exe)\nendif\n"),
            ("else after a negated term",
             "if not enable_secure_duckdb_bridge_opt.enabled()\n"
             "  test('x', exe)\nelse\n  test('epsilon', exe)\nendif\n"),
            ("elif after a negated term",
             "if not enable_secure_duckdb_bridge_opt.enabled()\n"
             "  test('x', exe)\nelif true\n  test('epsilon', exe)\n"
             "endif\n")):
        expect(sources(MESON_FIXTURE + meson, base),
               "E_GATE_UNCLASSIFIED", label)
    expect(sources(MESON_FIXTURE + "if enable_secure_duckdb_bridge_opt"
                   ".enabled()\n  test(name, exe)\nendif\n", base),
           "E_TEST_NAME", "test() without a literal name")

    saved = dict(ALLOWED)
    try:
        ALLOWED.clear()
        ALLOWED["delta"] = "fixture: asserted in another step"
        expect(sources(MESON_FIXTURE, base.replace(" delta", "")),
               None, "allow-listed name passes")
        expect(sources(MESON_FIXTURE, base),
               "E_ALLOW_STALE", "allow-listed name also run")
        ALLOWED.clear()
        ALLOWED["offbridge"] = "fixture: not secure-gated"
        expect(sources(MESON_FIXTURE, base),
               "E_ALLOW_STALE", "allow-listed name not secure-gated")
        ALLOWED.clear()
        ALLOWED["delta"] = " "
        expect(sources(MESON_FIXTURE, base.replace(" delta", "")),
               "E_ALLOW_REASON", "allow-list entry without reason")
    finally:
        ALLOWED.clear()
        ALLOWED.update(saved)


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--self-test":
        self_test(Path(args[1]).resolve())
        print("CI secure suites self-test: OK")
        return 0
    if len(args) != 1:
        print(f"usage: {Path(sys.argv[0]).name} [--self-test] SOURCE_ROOT",
              file=sys.stderr)
        return 2
    try:
        check_contract(load_sources(Path(args[0]).resolve()))
    except ContractError as error:
        print(error, file=sys.stderr)
        return 1
    print("CI secure suites: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
