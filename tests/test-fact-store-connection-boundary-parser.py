#!/usr/bin/env python3
"""Direct regression tests for the connection-boundary parser helpers."""

from __future__ import annotations

import re

from fact_store_connection_boundary import parser


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


PROFILE = {"WYL_HAS_FACT_STORE": "1"}


def check_inventory_cache_ignores_unrelated_files() -> None:
    """A mutant of a file outside the include closure reuses the entry."""
    cache = parser.cached_inventory_code_for_profile
    files = {
        "wyrelog/a.c": '#include "b.h"\nint f(S *s) { return RAW(s); }\n',
        "wyrelog/b.h": "#define RAW(o) ((o)->conn)\n",
        "wyrelog/z.c": "int unrelated;\n",
    }
    cache.cache_clear()
    first = parser.inventory_code_for_profile(files, "wyrelog/a.c", PROFILE)
    check("->conn" in first, "header macro was not expanded")
    unrelated = dict(files, **{"wyrelog/z.c": "int unrelated_changed;\n"})
    second = parser.inventory_code_for_profile(
        unrelated, "wyrelog/a.c", PROFILE
    )
    check(second == first, "an unrelated file changed the inventory")
    check(cache.cache_sizes() == (0, 1),
          "an unrelated file defeated the inventory cache")
    header = dict(files, **{"wyrelog/b.h": "#define RAW(o) (0)\n"})
    third = parser.inventory_code_for_profile(header, "wyrelog/a.c", PROFILE)
    check(cache.cache_sizes() == (0, 2),
          "an included header did not invalidate the inventory")
    check("->conn" not in third, "a stale inventory survived a header change")


def check_validation_cache_keeps_only_kept_results() -> None:
    """end_validation drops a mutant's results and keeps the baseline's."""
    cache = parser.preprocessing_lines
    cache.cache_clear()
    with parser.results_kept():
        with parser.results_kept():
            pass
        baseline = cache("baseline\n")
    mutant = cache("mutant\n")
    check(cache.cache_sizes() == (1, 1), "results went to the wrong store")
    parser.end_validation()
    check(cache.cache_sizes() == (1, 0), "end_validation kept a mutant")
    check(cache("baseline\n") is baseline, "the baseline result was lost")
    check(cache("mutant\n") == mutant, "a recomputed result changed")


def check_inventory_closure_skips_test_files() -> None:
    """An include that names a tests/ file resolves past it, as the scan
    over the non-test sources always has."""
    parser.cached_inventory_code_for_profile.cache_clear()
    files = {
        "src/a.c": '#include "tests/s.h"\nint f(S *x) { return RAW(x); }\n',
        "tests/s.h": "#define RAW(o) (0)\n",
        "wyrelog/tests/s.h": "#define RAW(o) ((o)->conn)\n",
    }
    code = parser.inventory_code_for_profile(files, "src/a.c", PROFILE)
    check("->conn" in code, "a tests/ header shadowed the project header")


def main() -> int:
    lines = parser.preprocessing_lines(
        "/* hidden { } */\nvalue // hidden\n\"text -> conn\" 'x'\n"
    )
    check(lines[0].strip() == "", "block comments must preserve lines")
    check(lines[1].startswith("value"), "line comment changed code")
    check('"text -> conn"' in lines[2], "string literal was removed")
    check("'x'" in lines[2], "character literal was removed")

    nested = "call(one, inner(two, three), final)"
    arguments, end = parser.invocation_arguments(nested, nested.index("("))
    check(len(arguments) == 3 and end == len(nested), "nested call parsing failed")
    check(
        parser.matching_delimiter("{a: [b, {c: 1}]}", 0, "{", "}") == 15,
        "nested brace parsing failed",
    )

    definitions = {
        "JOIN": (("left", "right"), "left ## right"),
        "ALIAS": (None, "JOIN"),
    }
    expanded = parser.expand_macros("ALIAS(foo, bar)", definitions)
    check("foobar" in expanded, "macro alias/token paste expansion failed")
    check(
        parser.normalize_function_designator("(& target)") == "target",
        "function designator normalization failed",
    )
    aliases = parser.local_alias_scopes(
        "void run(void) { void (*callback)(void) = first; callback(); "
        "callback = second; }"
    )
    check(aliases and any(item[0] == "callback" for item in aliases),
          "assignment/alias analysis failed")

    source = (
        "static void outer(void) { duckdb_open(); inner(); }\n"
        "static void inner(void) { duckdb_query(); }\n"
    )
    spans = parser.source_function_spans(source)
    check({name for _start, _end, name in spans} == {"outer", "inner"},
          "function spans missing")
    calls, outside = parser.duckdb_call_function_inventory(
        parser.active_code(source, set())
    )
    check(outside == 0 and calls["outer"] == 1 and calls["inner"] == 1,
          "DuckDB call inventory failed")

    profiles = parser.external_condition_values(
        "#if WYL_MODE == 2\nvalue\n#endif\n"
    )
    check("WYL_MODE" in profiles and "2" in profiles["WYL_MODE"],
          "conditional profile extraction failed")
    check(re.match(r"^foo$", parser.collapse_token_pastes("foo ##")) is not None,
          "token paste cleanup failed")
    check_inventory_cache_ignores_unrelated_files()
    check_inventory_closure_skips_test_files()
    check_validation_cache_keeps_only_kept_results()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
