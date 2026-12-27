#!/usr/bin/env python3
"""Check the macOS skip messages against the coverage page (#1656).

docs/fact-offline-restore-macos-coverage.md records, row by row, which
macOS tests cover each Linux-only family of
tests/test-fact-offline-backup-source.c.  Each row ends with one fenced
block that lists the row's cases, relative to /fact-offline-backup-source/,
and the exact message they skip with on macOS:

    ```skip
    path: tenant-commit-retain/after-begin
    path: tenant-commit-retain/after-rename

    offline restore is Linux-only; partially covered on macOS by ...
    ```

A row ported to macOS has a ``runs`` block, with paths only.  The message
is wrapped at spaces, and its lines are joined with one space.

On every host, the check compares the page with the C source and
tests/meson.build:
- each message is a string in the source, and every string there that
  says "covered" is the message of some row;
- every case registered to a function that holds such a string, or calls
  one that does (macos_cover_for and its callers), is on the page, so a
  new mode cannot take an existing claim unseen; a path built at run time
  must lie in the suite of a ``skip`` row;
- every fact-offline-restore-* suite a message names is a meson test.

Given the test binary, on macOS, it also checks the cases themselves:
- every path on the page is a case of the binary, and every macos/...
  path a message names is a case or a suite of cases;
- a suite that holds a case of a ``skip`` row holds no case missing from
  the page;
- every case of a ``skip`` row, selected without its children, skips with
  exactly its row's message.
A ``runs`` row is never run.

The page's prose is not parsed: that a message names no more than its
row's macOS entry lists is left to review.  A Linux-only skip that claims
no coverage is outside the check.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys


ROOT = "/fact-offline-backup-source/"
ROW_HEADING = re.compile(r"^(?:## Row |### )(\w+): ")
FENCE_OPEN = re.compile(r"^```(skip|runs)\s*$")
TAP_RESULT = re.compile(r"^(ok|not ok) \d+ (\S+)(?: # SKIP ?(.*))?$")
TAP_PLAN = re.compile(r"^1\.\.(\d+)$")
LISTED = re.compile(r"^(?:# )?(/\S+)$")
BY_REQUEST = "by request (-s option)"
CLAIM = re.compile(r"\bcovered\b")
SUITE_NAME = re.compile(r"\bfact-offline-restore-[a-z0-9-]*[a-z0-9*]")
MACOS_PATH = re.compile(r"(?<![\w/-])macos/[A-Za-z0-9/_-]*[A-Za-z0-9*]")
FUNCTION_HEADER = re.compile(r"\b([A-Za-z_]\w*)\s*\([^{}]*\)\s*$")
REGISTRATION = re.compile(r"\bg_test_add(_data_func|_func|_vtable|)\s*\(")
FUNCTION_NAME = re.compile(r"[A-Za-z_]\w*")
TIMEOUT = 25


class CheckError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


@dataclass(frozen=True)
class Row:
    name: str
    kind: str
    paths: tuple[str, ...]
    message: str | None


def parse_page(text: str) -> list[Row]:
    rows: list[Row] = []
    blocks: dict[str, int] = {}
    section: str | None = None
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("## ") or line.startswith("### "):
            heading = ROW_HEADING.match(line)
            section = heading.group(1) if heading else None
            if section is not None:
                if section in blocks:
                    raise CheckError("DUPLICATE_ROW", section)
                blocks[section] = 0
        fence = FENCE_OPEN.match(line)
        if fence is None:
            i += 1
            continue
        if section is None:
            raise CheckError("BLOCK_OUTSIDE_ROW", f"line {i + 1}")
        body: list[str] = []
        i += 1
        while i < len(lines) and lines[i] != "```":
            body.append(lines[i])
            i += 1
        if i == len(lines):
            raise CheckError("UNCLOSED_BLOCK", f"row {section}")
        i += 1
        rows.append(parse_block(section, fence.group(1), body))
        blocks[section] += 1
    for name, count in blocks.items():
        if count != 1:
            raise CheckError("ROW_BLOCKS", f"row {name} has {count} blocks")
    if not any(row.kind == "skip" for row in rows):
        raise CheckError("NO_SKIP_ROWS", "the page has no skip block")
    owner: dict[str, str] = {}
    for row in rows:
        for path in row.paths:
            if path in owner:
                raise CheckError("DUPLICATE_PATH",
                                 f"{path} in rows {owner[path]} and "
                                 f"{row.name}")
            owner[path] = row.name
    return rows


def parse_block(section: str, kind: str, body: list[str]) -> Row:
    paths: list[str] = []
    rest = len(body)
    for n, line in enumerate(body):
        if not line.startswith("path: "):
            rest = n
            break
        path = line[len("path: "):]
        if (path == "" or re.search(r"\s", path) or path.startswith("/")
                or path.endswith("/") or "//" in path):
            raise CheckError("BAD_PATH", f"row {section}: {line!r}")
        paths.append(path)
    if not paths:
        raise CheckError("BAD_BLOCK", f"row {section}: no path line")
    tail = body[rest:]
    if kind == "runs":
        if tail:
            raise CheckError("BAD_BLOCK",
                             f"row {section}: a runs block has a message")
        return Row(section, kind, tuple(paths), None)
    if len(tail) < 2 or tail[0] != "":
        raise CheckError("BAD_BLOCK",
                         f"row {section}: no blank line and message")
    words = tail[1:]
    if any(line == "" or line != line.strip() or "  " in line
           for line in words):
        raise CheckError("BAD_BLOCK",
                         f"row {section}: the message has a blank, padded "
                         "or doubly spaced line")
    return Row(section, kind, tuple(paths), " ".join(words))


@dataclass(frozen=True)
class CSource:
    """C text with comments and literals blanked, and its string runs."""
    code: str
    strings: list[tuple[int, str]]
    functions: dict[str, tuple[int, int]]


def scan_c(source: str) -> CSource:
    """Blank comments, character and string literals, keeping offsets.

    Each run of adjacent string literals is joined, escapes kept, and
    recorded at the offset of its first literal."""
    code = list(source)
    runs: list[tuple[int, str]] = []
    i, n = 0, len(source)
    last_end = -1

    def blank(start: int, stop: int) -> None:
        for k in range(start, stop):
            if code[k] != "\n":
                code[k] = " "

    while i < n:
        two = source[i:i + 2]
        if two == "//":
            stop = source.find("\n", i)
            stop = n if stop < 0 else stop
            blank(i, stop)
            i = stop
        elif two == "/*":
            stop = source.find("*/", i + 2)
            stop = n if stop < 0 else stop + 2
            blank(i, stop)
            i = stop
        elif source[i] in "\"'":
            quote, k = source[i], i + 1
            while k < n and source[k] != quote and source[k] != "\n":
                k += 2 if source[k] == "\\" else 1
            stop = min(k + 1, n)
            if quote == '"':
                text = source[i + 1:k]
                between = "".join(code[last_end:i]) if last_end >= 0 else "x"
                if runs and between.strip() == "":
                    runs[-1] = (runs[-1][0], runs[-1][1] + text)
                else:
                    runs.append((i, text))
                last_end = stop
            blank(i, stop)
            i = stop
        else:
            i += 1
    text = "".join(code)
    return CSource(text, runs, function_bodies(text))


def function_bodies(code: str) -> dict[str, tuple[int, int]]:
    """Each function defined at file scope, and the span of its body.

    A brace opened at file scope after "name (...)" with no "=" before it
    opens a function body, whatever the layout of the definition.  A brace
    in the first column is taken at file scope, which keeps the count
    right past preprocessor branches that each open a brace."""
    bodies: dict[str, tuple[int, int]] = {}
    depth, open_at = 0, 0
    for k, char in enumerate(code):
        first_column = k == 0 or code[k - 1] == "\n"
        if char == "{":
            if first_column:
                depth = 0
            if depth == 0:
                open_at = k
            depth += 1
        elif char == "}":
            if first_column:
                depth = 1
            depth -= 1
            if depth == 0:
                start = max(code.rfind(";", 0, open_at),
                            code.rfind("}", 0, open_at),
                            code.rfind("\n#", 0, open_at)) + 1
                header = code[start:open_at]
                if header.startswith("#"):
                    header = header.split("\n", 1)[-1]
                found = FUNCTION_HEADER.search(header)
                if found and "=" not in header:
                    bodies[found.group(1)] = (open_at + 1, k)
    return bodies


def c_strings(source: str) -> set[str]:
    return {text for _, text in scan_c(source).strings}


def claims(text: str) -> bool:
    return CLAIM.search(text) is not None


def claim_functions(scanned: CSource) -> set[str]:
    """Functions whose body holds a coverage claim or calls one that does."""
    bodies = scanned.functions
    named = {name for name, (start, stop) in bodies.items()
             if any(start <= at < stop and claims(text)
                    for at, text in scanned.strings)}
    grown = True
    while grown:
        grown = False
        for name, (start, stop) in bodies.items():
            if name in named:
                continue
            body = scanned.code[start:stop]
            if any(re.search(r"\b%s\s*\(" % re.escape(callee), body)
                   for callee in named):
                named.add(name)
                grown = True
    return named


def call_args(code: str, open_paren: int) -> list[tuple[int, int]]:
    """Spans of the top-level arguments of the call opening there."""
    depth, start, spans = 0, open_paren + 1, []
    for k in range(open_paren, len(code)):
        char = code[k]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                spans.append((start, k))
                return spans
        elif char == "," and depth == 1:
            spans.append((start, k))
            start = k + 1
    raise CheckError("UNREADABLE_SOURCE", f"unclosed call at {open_paren}")


def literal_at(scanned: CSource, span: tuple[int, int]) -> str | None:
    """The string run that is the whole of an argument, if it is one."""
    a, b = span
    if scanned.code[a:b].strip() != "":
        return None
    inside = [text for at, text in scanned.strings if a <= at < b]
    return inside[0] if len(inside) == 1 else None


def built_path(scanned: CSource, name: str, before: int) -> str:
    """The suite of a path variable built by g_strdup_printf or
    g_strconcat from a root literal, as "<suite>/*".  The variable's last
    assignment before the registration must be that build."""
    window = max(0, before - 600)
    assignments = list(re.finditer(r"\b%s\s*=(?!=)" % re.escape(name),
                                   scanned.code[window:before]))
    if assignments:
        last = window + assignments[-1].end()
        build = re.match(r"\s*g_(?:strdup_printf|strconcat)\s*\(",
                         scanned.code[last:before])
        if build:
            stem = literal_at(scanned, call_args(
                scanned.code, last + build.end() - 1)[0])
            if stem is not None and stem.startswith(ROOT):
                return stem.split("%", 1)[0].rsplit("/", 1)[0] + "/*"
    raise CheckError("UNREADABLE_SOURCE",
                     f"registration at {before} has a path the check "
                     "cannot read")


def registered_cases(scanned: CSource, functions: set[str]) -> list[str]:
    """Paths registered to those functions.

    A path built at run time is read from the g_strdup_printf or
    g_strconcat that builds its variable, and is returned as its suite
    followed by "/*".  A g_test_add_func or g_test_add_data_func whose
    function is not named outright cannot be read."""
    cases = []
    for found in REGISTRATION.finditer(scanned.code):
        spans = call_args(scanned.code, found.end() - 1)
        if found.group(1) in ("_func", "_data_func"):
            last = scanned.code[slice(*spans[-1])].strip()
            if FUNCTION_NAME.fullmatch(last) is None or last not in \
                    scanned.functions:
                raise CheckError("UNREADABLE_SOURCE",
                                 f"registration at {found.start()} names "
                                 f"its function as {last!r}")
        if not any(re.search(r"\b%s\b" % re.escape(function),
                             scanned.code[a:b])
                   for a, b in spans[1:] for function in functions):
            continue
        path = literal_at(scanned, spans[0])
        if path is None:
            variable = scanned.code[slice(*spans[0])].strip()
            if FUNCTION_NAME.fullmatch(variable) is None:
                raise CheckError("UNREADABLE_SOURCE",
                                 f"registration at {found.start()} has a "
                                 "path the check cannot read")
            path = built_path(scanned, variable, found.start())
        if not path.startswith(ROOT):
            raise CheckError("UNREADABLE_SOURCE", f"path {path}")
        cases.append(path[len(ROOT):])
    return cases


def test_names(meson: str) -> set[str]:
    return set(re.findall(r"\btest\(\s*'([^']+)'", meson))


def check_source(rows: list[Row], source: str, meson: str) -> None:
    scanned = scan_c(source)
    strings = {text for _, text in scanned.strings}
    messages = {row.message for row in rows if row.message is not None}
    for row in rows:
        if row.message is not None and row.message not in strings:
            raise CheckError("MESSAGE_NOT_IN_SOURCE",
                             f"row {row.name}: {row.message}")
    for string in sorted(strings):
        if claims(string) and string not in messages:
            raise CheckError("UNRECORDED_MESSAGE", string)
    names = test_names(meson)
    for row in rows:
        for suite in SUITE_NAME.findall(row.message or ""):
            if not (suite.rstrip("*") in names if not suite.endswith("*")
                    else any(name.startswith(suite[:-1]) for name in names)):
                raise CheckError("UNKNOWN_SUITE",
                                 f"row {row.name} names {suite}")
    owner = {path for row in rows for path in row.paths}
    families = {path.rsplit("/", 1)[0] for row in rows if row.kind == "skip"
                for path in row.paths if "/" in path}
    for case in registered_cases(scanned, claim_functions(scanned)):
        if case.endswith("/*"):
            if case[:-2] not in families:
                raise CheckError("UNRECORDED_CASE",
                                 f"{case} is registered to a function that "
                                 "claims macOS coverage, in no row's suite")
        elif case not in owner:
            raise CheckError("UNRECORDED_CASE",
                             f"{case} is registered to a function that "
                             "claims macOS coverage, on no row")


def listed_paths(listing: str) -> list[str]:
    paths = []
    for line in listing.split("\n"):
        found = LISTED.match(line.strip())
        if found and found.group(1).startswith(ROOT):
            paths.append(found.group(1)[len(ROOT):])
    return paths


def plan(rows: list[Row], listed: list[str]) -> tuple[list[str], list[str]]:
    """The cases to run, and the subtrees to exclude while running them."""
    owner = {path: row for row in rows for path in row.paths}
    known = set(listed)
    for path, row in owner.items():
        if path not in known:
            raise CheckError("STALE_PATH",
                             f"row {row.name}: {path} is not a case")
    families = {path.rsplit("/", 1)[0] for row in rows if row.kind == "skip"
                for path in row.paths if "/" in path}
    for path in listed:
        for family in families:
            if path.startswith(family + "/") and path not in owner:
                raise CheckError("UNLISTED",
                                 f"{path} is in suite {family} but on no "
                                 "row")
    for row in rows:
        for name in MACOS_PATH.findall(row.message or ""):
            stem = name.rstrip("*")
            under = stem if name.endswith("*") else stem + "/"
            if not any(path == stem or path.startswith(under)
                       for path in listed):
                raise CheckError("UNKNOWN_PATH",
                                 f"row {row.name} names {name}, no case")
    selected = [path for path in listed
                if path in owner and owner[path].kind == "skip"]
    excluded = [path for path in selected
                if any(other.startswith(path + "/") for other in listed)]
    return selected, excluded


def check_results(rows: list[Row], selected: list[str], tap: str) -> None:
    owner = {path: row for row in rows for path in row.paths}
    results: dict[str, tuple[str, str | None]] = {}
    count = 0
    last_plan: int | None = None
    for line in tap.split("\n"):
        planned = TAP_PLAN.match(line)
        if planned:
            last_plan = int(planned.group(1))
            continue
        found = TAP_RESULT.match(line)
        if found is None:
            continue
        count += 1
        status, path, skip = found.groups()
        if not path.startswith(ROOT):
            raise CheckError("UNEXPECTED_RUN", path)
        path = path[len(ROOT):]
        if path in results:
            raise CheckError("DUPLICATE_RESULT", path)
        results[path] = (status, skip)
    if last_plan is None or last_plan != count:
        raise CheckError("BAD_PLAN",
                         f"{count} results against plan {last_plan}")
    for path, (status, skip) in results.items():
        if path not in selected:
            if status == "ok" and skip == BY_REQUEST:
                continue
            raise CheckError("UNEXPECTED_RUN", f"{path} ran")
        row = owner[path]
        if status != "ok":
            raise CheckError("FAILED", path)
        if skip is None:
            raise CheckError("NOT_SKIPPED",
                             f"{path} ran here; row {row.name} says it "
                             "skips")
        if skip != row.message:
            raise CheckError("WRONG_MESSAGE",
                             f"{path} (row {row.name}) skips with: {skip}")
    for path in selected:
        if path not in results:
            raise CheckError("NO_RESULT", path)


def run(binary: str, args: list[str]) -> str:
    try:
        done = subprocess.run([binary, *args], capture_output=True,
                              encoding="utf-8", errors="replace",
                              check=False, timeout=TIMEOUT)
    except subprocess.TimeoutExpired as error:
        raise CheckError("TIMEOUT", f"{binary} ran past {TIMEOUT} s; was "
                         "the selection dropped?") from error
    if done.returncode != 0:
        raise CheckError("EXIT", f"{binary} exited {done.returncode}: "
                         f"{done.stderr.strip()[-400:]}")
    return done.stdout


def build_args(selected: list[str], excluded: list[str]) -> list[str]:
    args = ["--tap"]
    for path in selected:
        args += ["-p", ROOT + path]
    for path in excluded:
        args += ["-x", ROOT + path + "/"]
    return args


def check(page: Path, source: Path, meson: Path,
          binary: str | None) -> int:
    try:
        rows = parse_page(page.read_text(encoding="utf-8"))
        check_source(rows, source.read_text(encoding="utf-8"),
                     meson.read_text(encoding="utf-8"))
        if binary is None:
            print("the page matches the source")
            return 0
        selected, excluded = plan(rows, listed_paths(run(binary, ["-l"])))
        check_results(rows, selected, run(binary,
                                          build_args(selected, excluded)))
    except CheckError as error:
        print(f"check-macos-skip-coverage: {error}", file=sys.stderr)
        return 1
    print(f"{len(selected)} cases skip with their row's message")
    return 0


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


SELF_TEST_PAGE = """\
# Title

## Row 1: top

```skip
path: top

the top
message
```

## Rows 9a-9b: two

### 9a: fam/a

```skip
path: fam/a
path: fam/b

the fam message, covered by macos/x (fact-offline-restore-x)
```

### 9b: fam/ported

```runs
path: fam/ported
```

## Other

```text
not a row block
```
"""

SELF_TEST_SOURCE = """\
/* "covered" in a comment is not a string; nor is "/*" here */
static const gchar *url = "http://h/*x";

static void
test_top (gconstpointer data)
{
  g_test_skip ("the top "
      "message");
}

static const gchar *
cover_for (const gchar *mode)
{
  return g_str_has_prefix (mode, "z") ? NULL
      : "the fam message, covered by macos/x (fact-offline-restore-x)";
}

static void
test_fam (gconstpointer data)
{
  g_test_skip (cover_for (data));
}

static void
test_plain (void)
{
  g_test_skip ("Linux only, uncovered");
}

int
main (int argc, char **argv)
{
  g_test_add_func ("/fact-offline-backup-source/top", test_top);
  g_test_add_data_func ("/fact-offline-backup-source/fam/a", "a",
      test_fam);
  g_test_add_data_func ("/fact-offline-backup-source/fam/b", "b",
      test_fam);
  g_test_add_data_func ("/fact-offline-backup-source/fam/ported", "p",
      test_fam);
  for (guint i = 0; i < 1; i++) {
    g_autofree gchar *path = g_strdup_printf
          ("/fact-offline-backup-source/fam/%s", modes[i]);
    g_test_add_data_func (path, modes[i], test_fam);
  }
  g_test_add_func ("/fact-offline-backup-source/plain", test_plain);
  return g_test_run ();
}
"""

SELF_TEST_MESON = "test('fact-offline-restore-x', binary)\n"


def self_test() -> int:
    page = SELF_TEST_PAGE
    rows = parse_page(page)
    names = {row.name: row for row in rows}
    need(sorted(names) == ["1", "9a", "9b"])
    need(names["1"].message == "the top message")
    need(names["9b"].message is None)
    source, meson = SELF_TEST_SOURCE, SELF_TEST_MESON
    strings = c_strings(source)
    need("http://h/*x" in strings and "the top message" in strings)
    need(not any(claims(text) and "in a comment" in text
                 for text in strings))
    need(claim_functions(scan_c(source)) == {"cover_for", "test_fam"})
    expect(None, lambda: check_source(rows, source, meson))
    main_at = source.index("  return g_test_run")

    def register(line: str) -> str:
        return source[:main_at] + line + source[main_at:]

    expect("MESSAGE_NOT_IN_SOURCE", lambda: check_source(
        rows, source.replace('"message"', '"massage"'), meson))
    expect("UNRECORDED_MESSAGE", lambda: check_source(
        rows, source + 'static const char *s = "partially covered by y";\n',
        meson))
    expect("UNKNOWN_SUITE", lambda: check_source(rows, source, ""))
    # The macos_cover_for fallback: a mode in a new suite takes the claim.
    expect("UNRECORDED_CASE", lambda: check_source(rows, register(
        '  g_test_add_data_func ("/fact-offline-backup-source/fam2/z", '
        '"z", test_fam);\n'), meson))
    expect("UNRECORDED_CASE", lambda: check_source(rows, register(
        '  g_test_add_data_func ("/fact-offline-backup-source/fam/c", '
        '"c", test_fam);\n'), meson))
    wrapper = ("static void\ntest_wrap (gconstpointer data)\n{\n"
               "  test_fam (data);\n}\n\n")
    expect("UNRECORDED_CASE", lambda: check_source(rows, (wrapper + register(
        '  g_test_add_data_func ("/fact-offline-backup-source/wrap", '
        'NULL, test_wrap);\n')), meson))
    expect("UNRECORDED_CASE", lambda: check_source(rows, source.replace(
        '"/fact-offline-backup-source/fam/%s"',
        '"/fact-offline-backup-source/new/%s"'), meson))
    unreadable = ("static void\ntest_c (void)\n{\n}\n\nint\nmain (void)\n"
                  "{\n  g_test_add_func (path, test_c);\n}\n")
    expect("UNREADABLE_SOURCE", lambda: registered_cases(
        scan_c(unreadable), {"test_c"}))
    # A path from a macro root, a cast or an alias for the function.
    for line in ('  g_autofree gchar *p = g_strdup_printf (ROOT_DIR "%s", m);'
                 '\n  g_test_add_data_func (p, m, test_fam);\n',
                 '  g_test_add_data_func ("/fact-offline-backup-source/fam/a",'
                 ' "a", (GTestDataFunc) test_fam);\n',
                 '  GTestDataFunc fn = test_fam;\n  g_test_add_data_func '
                 '("/fact-offline-backup-source/fam/a", "a", fn);\n'):
        expect("UNREADABLE_SOURCE", lambda line=line: check_source(
            rows, register(line), meson))
    expect("UNREADABLE_SOURCE", lambda: check_source(rows, source.replace(
        "    g_test_add_data_func (path, modes[i], test_fam);",
        '    path = g_strdup ("/fact-offline-backup-source/new/y");\n'
        "    g_test_add_data_func (path, modes[i], test_fam);"), meson))
    expect("UNRECORDED_CASE", lambda: check_source(rows, register(
        '  g_test_add_vtable ("/fact-offline-backup-source/v", 0, NULL, '
        'NULL, (GTestFixtureFunc) test_fam, NULL);\n'), meson))
    # A definition on one line is a function too.
    one_line = source.replace("static void\ntest_fam (gconstpointer data)\n{",
                              "static void test_fam(gconstpointer data) {")
    need(one_line != source)
    need("test_fam" in claim_functions(scan_c(one_line)))
    need(build_args(["a", "b"], ["a"]) == [
        "--tap", "-p", ROOT + "a", "-p", ROOT + "b", "-x", ROOT + "a/"])

    listed = ["top", "top/child", "fam/a", "fam/b", "fam/ported", "other",
              "macos/x/case"]
    selected, excluded = plan(rows, listed)
    expect("UNKNOWN_PATH", lambda: plan(rows, listed[:-1]))
    need(selected == ["top", "fam/a", "fam/b"])
    # A selected case that is also a suite: -p would run its children.
    need(excluded == ["top"])
    expect("STALE_PATH", lambda: plan(rows, [p for p in listed
                                            if p != "fam/b"]))
    # A mode added to a row's suite later is on no row.
    expect("UNLISTED", lambda: plan(rows, listed + ["fam/new"]))
    expect(None, lambda: plan(rows, listed + ["family/new"]))

    def tap(results: dict[str, str | None], status: str = "ok",
            plan_count: int | None = None) -> str:
        out = ["# random seed"]
        for n, (path, skip) in enumerate(results.items(), 1):
            tail = "" if skip is None else f" # SKIP {skip}"
            out.append(f"{status} {n} {ROOT}{path}{tail}")
            out.append(f"1..{n if plan_count is None else plan_count}")
        return "\n".join(out)

    fam = names["9a"].message
    good = {"top": "the top message", "top/child": BY_REQUEST,
            "fam/a": fam, "fam/b": fam}
    expect(None, lambda: check_results(rows, selected, tap(good)))
    # The macos_cover_for fallback: a case skips with another row's text.
    expect("WRONG_MESSAGE", lambda: check_results(
        rows, selected, tap({**good, "fam/b": "the top message"})))
    expect("NOT_SKIPPED", lambda: check_results(
        rows, selected, tap({**good, "fam/a": None})))
    expect("FAILED", lambda: check_results(
        rows, selected, tap(good, "not ok")))
    short = dict(good)
    del short["fam/b"]
    expect("NO_RESULT", lambda: check_results(rows, selected, tap(short)))
    # A dropped selection runs cases nobody asked for.
    expect("UNEXPECTED_RUN", lambda: check_results(
        rows, selected, tap({**good, "other": None})))
    expect("UNEXPECTED_RUN", lambda: check_results(
        rows, selected, tap({**good, "top/child": None})))
    expect("BAD_PLAN", lambda: check_results(
        rows, selected, tap(good, plan_count=9)))
    expect("BAD_PLAN", lambda: check_results(rows, selected, "# nothing"))
    doubled = tap(good) + f"\nok 5 {ROOT}fam/a # SKIP {fam}\n1..5"
    expect("DUPLICATE_RESULT", lambda: check_results(rows, selected,
                                                     doubled))
    need(listed_paths("# random\n# /fact-offline-backup-source/a/b\n"
                      "/fact-offline-backup-source/c\n/other/d\n")
         == ["a/b", "c"])

    mutants = {
        "ROW_BLOCKS": page.replace("```runs\npath: fam/ported\n```\n", ""),
        "BLOCK_OUTSIDE_ROW": page.replace("```text", "```skip"),
        "DUPLICATE_PATH": page.replace("path: fam/b", "path: top"),
        "BAD_PATH": page.replace("path: fam/b", "path: /fam/b"),
        "DUPLICATE_ROW": page.replace("### 9b:", "### 9a:"),
        "UNCLOSED_BLOCK": page.split("path: fam/ported\n")[0]
                          + "path: fam/ported\n",
        "NO_SKIP_ROWS": page.replace("```skip", "```runs")
                            .replace("\nthe top\nmessage\n", "")
                            .replace("\n" + fam + "\n", ""),
    }
    for code, text in mutants.items():
        expect(code, lambda text=text: parse_page(text))
    for broken in ("path: fam/ported\n\nmessage\n",
                   "path: fam/ported\nmessage\n"):
        expect("BAD_BLOCK", lambda broken=broken: parse_page(page.replace(
            "path: fam/ported\n", broken)))
    for broken in ("\n\nthe top\n\nmessage\n", "\n\nthe  top\nmessage\n",
                   "\nthe top\nmessage\n", "\n\nthe top \nmessage\n"):
        expect("BAD_BLOCK", lambda broken=broken: parse_page(page.replace(
            "\n\nthe top\nmessage\n", broken)))

    # The page and the source in the tree agree, on every host.
    root = Path(__file__).resolve().parent.parent
    real = parse_page((root / "docs" / "fact-offline-restore-macos-coverage"
                       ".md").read_text(encoding="utf-8"))
    check_source(real, (root / "tests" / "test-fact-offline-backup-source.c")
                 .read_text(encoding="utf-8"),
                 (root / "tests" / "meson.build").read_text(encoding="utf-8"))
    print("self-test passed")
    return 0


def main() -> int:
    args = sys.argv[1:]
    if args == ["--self-test"]:
        return self_test()
    if len(args) not in (3, 4):
        print("usage: check-macos-skip-coverage.py PAGE SOURCE MESON_BUILD "
              "[BINARY] | --self-test", file=sys.stderr)
        return 2
    return check(Path(args[0]), Path(args[1]), Path(args[2]),
                 args[3] if len(args) == 4 else None)


if __name__ == "__main__":
    raise SystemExit(main())
