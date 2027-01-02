#!/usr/bin/env python3
"""Guard the hosted-runner build boundary for source-pinned DuckDB."""

from pathlib import Path
import re
import sys


root = Path(sys.argv[1])
meson = (root / "tests" / "meson.build").read_text(encoding="utf-8")
step_name = "      - name: Build secure DuckDB backend from pinned source"
provision_secure_name = "      - name: Provision secure DuckDB compile swap"
remove_secure_name = "      - name: Remove secure DuckDB compile swap"
provision_seam_name = "      - name: Provision bounded Linux compile swap"
remove_seam_name = "      - name: Remove bounded Linux compile swap"


def logical_commands(step):
    run_start = step.index("        run: |\n") + len("        run: |\n")
    commands = []
    current = ""
    for line in step[run_start:].splitlines():
        stripped = line.strip()
        current = f"{current} {stripped}".strip()
        if current.endswith("\\"):
            current = current[:-1].rstrip()
        else:
            commands.append(current)
            current = ""
    if current:
        commands.append(current)
    return commands


# A job ends at the next line that is not a comment and is indented less
# than a job's fields: the next job header, or a top-level key (#1651).
# Ending it at a named later job instead lets a check on this job pass by
# matching text in a job that was added in between.
NEXT_JOB = re.compile(r"^ {0,3}[^\s#]", re.M)


def job(workflow, name):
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


def named_step(job_text, name):
    start = job_text.find(name)
    if start == -1:
        step = name.strip().removeprefix("- name: ")
        raise SystemExit(f"workflow step {step!r} is missing from its job")
    end = job_text.find("\n      - name:", start + len(name))
    if end == -1:
        end = len(job_text)
    return job_text[start:end]


for workflow_name in ("ci-pr.yml", "ci-main.yml"):
    workflow = (
        root / ".github" / "workflows" / workflow_name
    ).read_text(encoding="utf-8")
    build_posix = job(workflow, "build-posix")
    checkpoint_seam = job(workflow, "duckdb-checkpoint-seam")
    windows_build = job(workflow, "build-windows")
    if "    timeout-minutes: 45\n" in build_posix:
        raise SystemExit(f"{workflow_name} POSIX build timeout was restored")
    provision_secure = named_step(build_posix, provision_secure_name)
    step = named_step(build_posix, step_name)
    remove_secure = named_step(build_posix, remove_secure_name)
    commands = logical_commands(step)
    setup_command = (
        "CC=cc CXX=c++ meson setup build-secure-duckdb "
        "-Denable_fact_store=enabled "
        "-Denable_audit=enabled "
        "-Dduckdb_source=subproject "
        "-Denable_secure_duckdb_bridge=enabled"
    )
    inherited_setup_command = (
        "meson setup build-secure-duckdb "
        "-Denable_fact_store=enabled "
        "-Denable_audit=enabled "
        "-Dduckdb_source=subproject "
        "-Denable_secure_duckdb_bridge=enabled"
    )
    compile_command = (
        '/usr/bin/time "${time_args[@]}" '
        "meson compile -C build-secure-duckdb -j 3 "
        "test-fact-artifact-inventory "
        "test-fact-artifact-inventory-consumers "
        "test-fact-artifact-namespace "
        "test-fact-artifact-transition-driver "
        "test-fact-artifact-transition-posix "
        "test-secure-duckdb-bridge "
        "test-secure-duckdb-filesystem "
        "test-secure-duckdb-recording-filesystem "
        "test-fact-replay"
    )
    test_command = (
        "meson test -C build-secure-duckdb --no-rebuild "
        "fact-artifact-inventory-contract "
        "fact-artifact-inventory-consumer-contract "
        "fact-artifact-namespace-inventory "
        "fact-artifact-inventory-consumer-wiring "
        "fact-artifact-inventory-consumer-wiring-self "
        "fact-artifact-transition-driver "
        "fact-artifact-transition-driver-wiring "
        "fact-artifact-transition-driver-wiring-self "
        "fact-artifact-transition-posix "
        "secure-duckdb-bridge secure-duckdb-filesystem "
        "secure-duckdb-recording-filesystem fact-replay --print-errorlogs"
    )
    if commands.count(setup_command) != 1:
        raise SystemExit(
            f"{workflow_name} Linux secure setup must use native compilers"
        )
    setup_index = commands.index(setup_command)
    if commands[setup_index - 1:setup_index + 4] != [
        'if [ "$RUNNER_OS" = Linux ]; then',
        setup_command,
        "else",
        inherited_setup_command,
        "fi",
    ]:
        raise SystemExit(
            f"{workflow_name} native compiler override escaped Linux"
        )
    if commands.count(compile_command) != 1:
        raise SystemExit(
            f"{workflow_name} must compile exactly the bounded secure targets"
        )
    if (
        'time_args=(-v)' not in commands
        or 'time_args=(-l)' not in commands
    ):
        raise SystemExit(
            f"{workflow_name} secure compile resource telemetry drifted"
        )
    if commands.count(test_command) != 1:
        raise SystemExit(
            f"{workflow_name} must test exactly the built secure targets"
        )
    if commands.index(compile_command) > commands.index(test_command):
        raise SystemExit(
            f"{workflow_name} tests run before the bounded explicit compile"
        )
    if not (
        build_posix.index(provision_secure_name)
        < build_posix.index(step_name)
        < build_posix.index(remove_secure_name)
    ):
        raise SystemExit(
            f"{workflow_name} secure swap lifecycle ordering drifted"
        )
    if (
        "        if: runner.os == 'Linux'\n" not in provision_secure
        or logical_commands(provision_secure)
        != ["bash .github/scripts/duckdb-compile-swap.sh provision secure"]
    ):
        raise SystemExit(
            f"{workflow_name} secure swap provisioning is not Linux-only"
        )
    if (
        "        if: ${{ always() && runner.os == 'Linux' }}\n"
        not in remove_secure
        or logical_commands(remove_secure)
        != ["bash .github/scripts/duckdb-compile-swap.sh cleanup secure"]
    ):
        raise SystemExit(
            f"{workflow_name} secure swap cleanup lost always semantics"
        )
    if any(token in step for token in ("continue-on-error:", "|| true", "retry")):
        raise SystemExit(
            f"{workflow_name} secure source failure propagation was weakened"
        )

    windows_test_step = named_step(
        windows_build, "      - name: Build and test (clang-cl)"
    )
    required_windows_tests = (
        "secure-duckdb-bridge",
        "secure-duckdb-recording-filesystem",
        "fact-artifact-namespace-windows",
        "fact-provisioning-construct",
        "duckdb-after-walstart-no-wal",
        "duckdb-after-walstart-rendezvous",
        "duckdb-fixed-wal-successful-checkpoint",
        "duckdb-fixed-wal-pre-move-abort-reopen",
        "duckdb-fixed-wal-interrupted-recovery",
        "duckdb-fixed-wal-read-only-interrupted",
        "duckdb-fixed-wal-read-only-completed",
    )
    for token in required_windows_tests:
        if token not in windows_test_step:
            raise SystemExit(
                f"{workflow_name} native Windows secure gate lost {token}"
            )
    if (
        "if meson setup build-secure-duckdb-prebuilt" not in step
        or "-Dduckdb_source=prebuilt" not in step
    ):
        raise SystemExit(
            f"{workflow_name} secure prebuilt rejection was removed"
        )
    log_step = named_step(build_posix, "      - name: Upload meson logs on failure")
    if (
        "        if: ${{ failure() }}\n" not in log_step
        or "          path: |\n" not in log_step
        or "            builddir/meson-logs/\n" not in log_step
        or "            build-secure-duckdb/meson-logs/\n" not in log_step
    ):
        raise SystemExit(
            f"{workflow_name} does not retain secure Meson failure logs"
        )
    provision_seam = named_step(checkpoint_seam, provision_seam_name)
    remove_seam = named_step(checkpoint_seam, remove_seam_name)
    if logical_commands(provision_seam) != [
        "bash .github/scripts/duckdb-compile-swap.sh provision seam"
    ]:
        raise SystemExit(
            f"{workflow_name} checkpoint seam does not reuse swap provisioning"
        )
    if (
        "        if: ${{ always() && runner.os == 'Linux' }}\n"
        not in remove_seam
        or logical_commands(remove_seam)
        != ["bash .github/scripts/duckdb-compile-swap.sh cleanup seam"]
    ):
        raise SystemExit(
            f"{workflow_name} checkpoint seam does not reuse swap cleanup"
        )

# The offline restore suites run under ASan and UBSan with the secure bridge
# built from source (#1641). Pin what makes the job able to see a leak.
def active_commands(step):
    return [
        command for command in logical_commands(step)
        if command and not command.startswith("#")
    ]


offline_suites = (
    "fact-offline-backup-manifest",
    "fact-offline-backup-bundle",
    "fact-offline-restore-journal",
    "fact-offline-restore-journal-store",
    "fact-offline-restore-journal-stage",
    "fact-offline-restore-validation",
    "fact-offline-restore-stage",
    "fact-offline-restore-stage-metadata",
    "fact-offline-restore-stage-replay",
    "fact-offline-restore-tenant-old-binding",
    "fact-offline-restore-tenant-bound-abort",
    "fact-offline-restore-unseal-recovery",
    "fact-offline-restore-daemon-tenant-v8",
    "fact-offline-restore-daemon-tenant-force",
    "fact-offline-restore-daemon-tenant-force-busy-raced",
    "fact-offline-restore-daemon-tenant-force-graph-restores",
    "fact-offline-restore-daemon-tenant-force-tenant-restore",
    "fact-offline-restore-force-recovery",
    "fact-offline-restore-graph-coordinator",
    "fact-offline-restore-graph-import",
    # The orphan rollback cases, graph and tenant, that #1633 leaked in.
    "fact-offline-restore-graph-rollback",
    # The whole graph restores run with -p, and the catch-all with the
    # families split out of it (#1649).
    "fact-offline-restore-graph-schema-transition",
    "fact-offline-restore-graph-reserved-abort",
    "fact-offline-restore-replacement-evidence-carry",
    "fact-offline-backup-source",
    "fact-offline-restore-tenant-replacement-select",
    "fact-offline-restore-tenant-commit-v5-dispatch",
    "fact-offline-restore-session",
    "fact-offline-restore-record",
    "fact-offline-restore-tenant-companion-sync",
    "fact-offline-restore-tenant-commit-sync-staged",
)
offline_jobs = {}
for workflow_name in ("ci-pr.yml", "ci-main.yml"):
    workflow = (
        root / ".github" / "workflows" / workflow_name
    ).read_text(encoding="utf-8")
    offline = job(workflow, "offline-restore-sanitizer")
    offline_jobs[workflow_name] = offline
    setup = active_commands(named_step(
        offline, "      - name: Configure offline restore sanitizer build"
    ))
    if setup != [
        "CC=cc CXX=c++ meson setup build-offline-restore-sanitizer "
        "-Ddefault_library=static -Denable_tpm=disabled "
        "-Denable_client=enabled -Denable_fact_store=enabled "
        "-Denable_audit=enabled -Dduckdb_source=subproject "
        "-Denable_secure_duckdb_bridge=enabled "
        "-Db_sanitize=address,undefined"
    ]:
        raise SystemExit(
            f"{workflow_name} offline restore sanitizer setup drifted"
        )
    if active_commands(named_step(offline, provision_secure_name)) != [
        "bash .github/scripts/duckdb-compile-swap.sh provision secure"
    ] or active_commands(named_step(offline, remove_secure_name)) != [
        "bash .github/scripts/duckdb-compile-swap.sh cleanup secure"
    ]:
        raise SystemExit(
            f"{workflow_name} offline restore swap lifecycle drifted"
        )
    leak_check = active_commands(
        named_step(offline, "      - name: Verify leak detection is active")
    )
    if leak_check != [
        "sh tools/check-leak-detection-active.sh "
        "build-offline-restore-sanitizer/tests/test-fact-offline-backup-source "
        "build-offline-restore-sanitizer/wyrelog/wyctl"
    ]:
        raise SystemExit(f"{workflow_name} offline restore leak check drifted")
    instrumented = named_step(
        offline, "      - name: Verify only wyrelog is instrumented"
    )
    if (
        'raise SystemExit("source DuckDB is instrumented")' not in instrumented
        or '"-fsanitize=address,undefined" not in' not in instrumented
    ):
        raise SystemExit(f"{workflow_name} offline restore lost its flag check")
    tests = active_commands(named_step(
        offline, "      - name: Run offline restore tests under sanitizers"
    ))
    # The whole command: a suite name alone would survive --no-suite.
    if tests != [" ".join((
        "meson test -C build-offline-restore-sanitizer --no-rebuild",
        *offline_suites,
        "--num-processes 2 --timeout-multiplier 5 --print-errorlogs",
    ))]:
        raise SystemExit(
            f"{workflow_name} offline restore test command drifted"
        )
    if not (
        offline.index("Verify leak detection is active")
        < offline.index("Run offline restore tests under sanitizers")
    ):
        raise SystemExit(
            f"{workflow_name} offline restore leak check runs late"
        )
    for token in ("detect_leaks", "suppressions", "LSAN_OPTIONS",
                  "continue-on-error:", "|| true"):
        if token in offline.replace(
            "# detect_leaks is deliberately left at its default (on).", ""
        ):
            raise SystemExit(
                f"{workflow_name} offline restore weakened leak "
                f"detection: {token}"
            )
if offline_jobs["ci-pr.yml"] != offline_jobs["ci-main.yml"]:
    raise SystemExit("offline restore sanitizer job differs between workflows")

# A sanitized build must leave the source DuckDB archive uninstrumented,
# and the pin must sit on the target: -Dduckdb-source:b_sanitize=none is
# inert on meson 1.3.2, the ubuntu-latest apt version (#1641).
package = (
    root / "subprojects" / "packagefiles" / "duckdb-source" / "meson.build"
).read_text(encoding="utf-8")
library_start = package.index("duckdb_lib = static_library('duckdb',\n")
library_end = package.index("\n)\n", library_start)
library_code = "\n".join(
    line.split("#", 1)[0]
    for line in package[library_start:library_end].splitlines()
)
override_start = library_code.index("override_options : [")
override_end = library_code.index("]", override_start)
if "'b_sanitize=none'" not in library_code[override_start:override_end]:
    raise SystemExit("source DuckDB archive inherits the parent sanitizer")

runtime_registration = """if host_machine.system() == 'linux'
  test('duckdb-compile-swap', python3,
    args : [files('test-duckdb-compile-swap.py'),
      meson.project_source_root()])
endif
"""
if meson.count(runtime_registration) != 1:
    raise SystemExit("DuckDB swap lifecycle runtime must stay Linux-only")

print("Secure DuckDB hosted-runner CI boundary: OK")
