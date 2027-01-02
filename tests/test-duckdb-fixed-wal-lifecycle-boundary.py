#!/usr/bin/env python3
"""Guard the DuckDB v2.0.0 fixed-WAL lifecycle evidence boundary."""

from pathlib import Path
import re
import sys


# A job ends at the next line that is not a comment and is indented less
# than a job's fields: the next job header, or a top-level key (#1651).
# Ending it at a named later job instead lets a check on this job pass by
# matching text in a job that was added in between.
NEXT_JOB = re.compile(r"^ {0,3}[^\s#]", re.M)


def workflow_job(workflow, name):
    header = f"  {name}:\n"
    starts = [
        match.start()
        for match in re.finditer(rf"^{re.escape(header)}", workflow, re.M)
    ]
    if len(starts) != 1:
        raise SystemExit(f"workflow job {name} must occur exactly once")
    start = starts[0]
    following = NEXT_JOB.search(workflow, start + len(header))
    end = len(workflow) if following is None else following.start()
    return workflow[start:end]


root = Path(sys.argv[1])
source = (
    root / "tests" / "test-secure-duckdb-recording-filesystem.cc"
).read_text(encoding="utf-8")
meson = (root / "tests" / "meson.build").read_text(encoding="utf-8")
docs = (
    root / "docs" / "duckdb-fixed-wal-lifecycle-evidence.md"
).read_text(encoding="utf-8")

for forbidden in (
    "replacement_gate",
    "ObserveCheckpointSidecarRemoval",
    "PauseCheckpointMainOperation",
    "checkpoint_payload",
    "debug_checkpoint_sleep_ms",
):
    if forbidden in source:
        raise SystemExit(
            f"fixed WAL evidence regained a timing/filesystem gate: {forbidden}"
        )

required_source = (
    "assert_checkpoint_abort_child_exact_grammar",
    "assert_recovery_replacement_exact_grammar",
    "assert_incomplete_recovery_reopen_exact_grammar",
    '"BEFORE_WAL_FINISH"',
    '"BEFORE_HEADER"',
    "Checkpoint aborted before header write because of PRAGMA",
    "Checkpoint aborted before truncate because of PRAGMA",
    "source_pinned_open_flags (18)",
    "source_pinned_open_flags (1)",
    "g_assert_cmpuint (event->sequence, <, move.sequence);",
    "move.live_handles.size (), ==, 1",
    "assert_fixed_wal_rows",
    "drain_thread_until",
    "checkpoint concurrency threads did not drain within ",
)
for token in required_source:
    if token not in source:
        raise SystemExit(f"fixed WAL lifecycle grammar drifted: {token}")

helper_start = source.index("checkpoint_with_concurrent_commit (")
helper_end = source.index(
    "\nstatic void\ndump_handle_lifecycle_if_requested", helper_start
)
helper = source[helper_start:helper_end]
timeout_start = helper.index("if (!commit_finished)")
timeout_end = helper.index(
    'g_error ("checkpoint-WAL commit did not finish within 5000 ms");',
    timeout_start,
)
timeout_cleanup = helper[timeout_start:timeout_end]
required_timeout_cleanup = (
    "release_after_wal_start (latch);",
    "commit_drained = drain_thread_until",
    "checkpoint_drained = drain_thread_until",
)
for token in required_timeout_cleanup:
    if token not in timeout_cleanup:
        raise SystemExit(
            f"commit timeout lost bounded thread cleanup: {token}"
        )
if timeout_cleanup.index("release_after_wal_start (latch);") > min(
    timeout_cleanup.index("commit_drained = drain_thread_until"),
    timeout_cleanup.index("checkpoint_drained = drain_thread_until"),
):
    raise SystemExit("commit timeout must release the latch before draining")

named_tests = (
    "duckdb-fixed-wal-successful-checkpoint",
    "duckdb-fixed-wal-pre-move-abort-reopen",
    "duckdb-fixed-wal-interrupted-recovery",
    "duckdb-fixed-wal-read-only-interrupted",
    "duckdb-fixed-wal-read-only-completed",
)
for token in named_tests:
    if meson.count(token) != 1:
        raise SystemExit(f"focused seam test registration drifted: {token}")

seam_start = meson.index(
    "test_duckdb_after_walstart = executable("
)
seam_end = meson.index("\nendif", seam_start)
seam = meson[seam_start:seam_end]
for token in named_tests:
    if token not in seam:
        raise SystemExit(f"{token} escaped the native seam target")

for workflow_name in ("ci-pr.yml", "ci-main.yml"):
    workflow = (
        root / ".github" / "workflows" / workflow_name
    ).read_text(encoding="utf-8")
    job = workflow_job(workflow, "duckdb-checkpoint-seam")
    for token in named_tests + (
        "Repeat fixed WAL lifecycle evidence",
        "for iteration in 1 2 3 4 5",
    ):
        if token not in job:
            raise SystemExit(
                f"{workflow_name} fixed WAL repeat contract drifted: {token}"
            )

required_docs = (
    "AFTER_WAL_START",
    ".wal.checkpoint -> .wal",
    ".wal.recovery -> .wal",
    "BEFORE_WAL_FINISH",
    "BEFORE_HEADER",
    "complete relevant live-handle set",
    "v2.0.0",
)
for token in required_docs:
    if token not in docs:
        raise SystemExit(f"fixed WAL upgrade contract drifted: {token}")

print("DuckDB fixed WAL lifecycle boundary: OK")
