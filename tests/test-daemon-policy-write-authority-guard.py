#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Negative fixtures for the production daemon WRITE conformance guard."""

import argparse
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

def synthetic_db(root, real_root, real_build_root, compiler_id, compiler,
                 defines=(), extra=(), real_compiler_id=None):
    build_root = Path(root) / ".guard-build"
    build_root.mkdir(exist_ok=True)
    source = (Path(root) / "wyrelog/daemon/http.c").resolve()
    database = json.loads((Path(real_build_root) / "compile_commands.json").read_text(encoding="utf-8"))
    real_compiler_id = real_compiler_id or compiler_id
    real = next(e for e in database
        if synthetic_db.is_daemon_http_output(e.get("output"), real_compiler_id))
    if real.get("arguments"):
        real_argv = real["arguments"]
    elif real_compiler_id in ("clang-cl", "msvc"):
        real_argv = synthetic_db.windows_split(real["command"])
    else:
        real_argv = shlex.split(real["command"])
    inherited=[]; i=1
    while i<len(real_argv):
        arg=real_argv[i]
        if arg in ("-I","-D","-isystem","-include","-imacros","-iquote","--sysroot"):
            inherited.extend((arg,real_argv[i+1])); i+=2; continue
        if arg == "/clang:-isystem":
            inherited.extend((arg,real_argv[i+1])); i+=2; continue
        if arg.upper() in ("/I","/D","/FI"):
            inherited.extend((arg,real_argv[i+1])); i+=2; continue
        if arg.startswith(("-I","-D","-isystem","--sysroot=",
                           "/clang:-isystem")): inherited.append(arg)
        elif arg.upper().startswith(("/I","/D","/FI")): inherited.append(arg)
        i+=1
    defines = tuple(defines)
    if compiler_id in ("clang-cl", "msvc"):
        translated=[]; i=0
        while i<len(inherited):
            arg=inherited[i]
            if arg in ("-I","-isystem"):
                translated.append("/I"+inherited[i+1]); i+=2; continue
            if arg == "/clang:-isystem":
                translated.append("/I"+inherited[i+1].removeprefix("/clang:"))
                i+=2; continue
            if arg=="-D": translated.append("/D"+inherited[i+1]); i+=2; continue
            if arg.startswith("-I"): translated.append("/I"+arg[2:])
            elif arg.startswith("-isystem"): translated.append("/I"+arg[len("-isystem"):])
            elif arg.startswith("-D"): translated.append("/D"+arg[2:])
            elif arg.startswith("/clang:-isystem"):
                translated.append("/I"+arg[len("/clang:-isystem"):])
            elif arg.upper() in ("/I","/D","/FI"):
                translated.extend((arg,inherited[i+1])); i+=2; continue
            elif arg.upper().startswith(("/I","/D","/FI")): translated.append(arg)
            i+=1
        flags = (translated + ["/I" + str(real_build_root), "/I" + str(real_root),
            "/I" + str(Path(real_root) / "wyrelog")] +
            ["/D" + x for x in defines])
    else:
        flags = (inherited + ["-I" + str(real_build_root), "-I" + str(real_root),
            "-I" + str(Path(real_root) / "wyrelog")] +
            ["-D" + x for x in defines])
    windows = compiler_id in ("clang-cl", "msvc")
    output = ("wyrelog/wyrelogd.exe.p/daemon_http.c.obj" if windows
        else "wyrelog/wyrelogd.p/daemon_http.c.o")
    entry = {"directory": str(real_build_root),
        "arguments": list(compiler) + flags + list(extra) + ["-c", str(source),
            "-o", output],
        "file": str(source), "output": output}
    (build_root / "compile_commands.json").write_text(json.dumps([entry]), encoding="utf-8")
    return build_root

def run_guard_in_process(argv):
    """Run the imported guard on ARGV the way its command line would.

    The guard's own entry point maps the exception classes it expects to an
    "error:" line and exit status 1, and any other exception ends the
    interpreter with a traceback and the same status.  Mirror both so a
    fixture's verdict is the one a subprocess would have returned, while
    the lexer and owner-fault-matrix caches survive from one fixture to the
    next (#1413)."""
    stdout, stderr = io.StringIO(), io.StringIO()
    returncode = 0
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            invoke.module.main(argv)
        except (invoke.module.GuardError, OSError, ValueError,
                json.JSONDecodeError) as e:
            stderr.write(f"error: {e}\n")
            returncode = 1
        except SystemExit as e:
            returncode = e.code if isinstance(e.code, int) else 1
        except Exception:
            stderr.write(traceback.format_exc())
            returncode = 1
    return subprocess.CompletedProcess(argv, returncode, stdout.getvalue(),
        stderr.getvalue())

def invoke(guard, root, compiler_id, compiler, defines=(), build_root=None,
           extra=(), raw_only=False, print_candidate=False, in_process=True):
    if build_root is None:
        build_root = synthetic_db(root, invoke.real_root, invoke.real_build_root,
            compiler_id, compiler, defines, extra, invoke.real_compiler_id)
    argv = [str(root)]
    if raw_only:
        argv.append("--raw-only")
    else:
        argv += ["--build-root", str(build_root), "--compiler-id",
            compiler_id]
    if print_candidate:
        argv.append("--print-candidate")
    if in_process:
        return run_guard_in_process(argv)
    return subprocess.run([sys.executable, guard] + argv,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True)

def fact_store_flag(compiler_id, enabled):
    if compiler_id in ("clang-cl", "msvc"):
        return "/DWYL_HAS_FACT_STORE=1" if enabled else "/UWYL_HAS_FACT_STORE"
    return "-DWYL_HAS_FACT_STORE=1" if enabled else "-UWYL_HAS_FACT_STORE"

def expect_compile_db_rejected(guard, root, compiler_id, compiler, build_root,
                               database, label):
    (Path(build_root) / "compile_commands.json").write_text(
        json.dumps(database), encoding="utf-8")
    if invoke(guard, root, compiler_id, compiler,
              build_root=build_root).returncode == 0:
        raise SystemExit(f"guard accepted invalid compile database: {label}")

def fake_clang_script(compiler, actual_cl):
    common = ("#!/usr/bin/env python3\nimport os, subprocess, sys\n"
        "required={'/nologo','/E','/TC'}\n"
        "assert required.issubset(sys.argv[1:])\n"
        "count_path=os.environ.get('WYL_FAKE_COMPILER_COUNT')\n"
        "if count_path:\n"
        "    with open(count_path, 'a+', encoding='utf-8') as f:\n"
        "        f.seek(0, 2)\n"
        "        f.write('1\\n')\n")
    if actual_cl:
        return common + "MODE='cl'\n" + f"cmd={compiler!r}+sys.argv[1:]\n" + \
            "raise SystemExit(subprocess.run(cmd).returncode)\n"
    return common + "MODE='gnu'\n" + f"cmd={compiler!r}+['-E','-x','c']+" + \
        "['-D'+x[2:] if x.startswith('/D') else '-I'+x[2:] " + \
        "for x in sys.argv[1:] if x.startswith(('/D','/I'))]+" + \
        "[sys.argv[-1]]\nraise SystemExit(subprocess.run(cmd).returncode)\n"

def check_inherited_system_includes(module, compiler_id, compiler):
    with tempfile.TemporaryDirectory(prefix="wyrelog-system-includes-") as temp:
        root = Path(temp) / "source"
        source = root / "wyrelog/daemon/http.c"
        source.parent.mkdir(parents=True)
        source.write_text(
            '#include <inherited-only.h>\n'
            '#ifndef WYL_INHERITED_ONLY\n#error missing inherited header\n#endif\n'
            'int inherited_include_probe;\n', encoding="utf-8")
        include = Path(temp) / "system include only"
        include.mkdir()
        (include / "inherited-only.h").write_text(
            "#define WYL_INHERITED_ONLY 1\n", encoding="utf-8")
        real_build = Path(temp) / "real-build"
        real_build.mkdir()
        actual_cl = compiler_id in ("clang-cl", "msvc")
        fake = Path(temp) / "clang-cl.py"
        fake.write_text(fake_clang_script(compiler, actual_cl), encoding="utf-8")
        destinations = [(compiler_id, compiler),
            ("clang-cl", [sys.executable, str(fake)])]
        cases = [
            ("gcc", ["-isystem", str(include)]),
            ("gcc", ["-isystem" + str(include)]),
            ("clang-cl", ["/clang:-isystem" + str(include)]),
            ("clang-cl", ["/clang:-isystem", "/clang:" + str(include)]),
        ]
        for destination_id, destination in destinations:
            for source_id, flags in cases:
                if source_id == "clang-cl" and destination_id not in ("clang-cl", "msvc"):
                    continue
                output = ("wyrelog/wyrelogd.exe.p/daemon_http.c.obj"
                    if source_id == "clang-cl"
                    else "wyrelog/wyrelogd.p/daemon_http.c.o")
                arguments = ["cc"] + flags + ["-c", str(source)]
                for command_only in (False, True):
                    entry = {"directory": str(real_build),
                        "file": str(source), "output": output}
                    if command_only:
                        entry["command"] = (subprocess.list2cmdline(arguments)
                            if source_id == "clang-cl" else shlex.join(arguments))
                    else:
                        entry["arguments"] = arguments
                    (real_build / "compile_commands.json").write_text(
                        json.dumps([entry]), encoding="utf-8")
                    build = synthetic_db(root, root, real_build,
                        destination_id, destination, real_compiler_id=source_id)
                    try:
                        active = module.preprocess(root, build, destination_id)
                    except module.GuardError as error:
                        raise SystemExit(
                            f"inherited system include rejected ({source_id} -> "
                            f"{destination_id}, command={command_only}, {flags}): "
                            f"{error}") from error
                    if "int inherited_include_probe;" not in active:
                        raise SystemExit("inherited-only include probe was not preprocessed")

def mutate_function(source, name, old, new):
    start = source.index(name + " (")
    pos = source.index(old, start)
    return source[:pos] + source[pos:].replace(old, new, 1)

def acquire_statement(source, name, ordinal=0):
    start = source.index(name + " (")
    pos = start
    for _ in range(ordinal + 1):
        pos = source.index("wyl_daemon_policy_write_acquire (", pos)
        if _ != ordinal:
            pos += 1
    end = source.index(";", pos) + 1
    return source[pos:end]

def nested_write_scope(source):
    acquire = acquire_statement(source, "tenant_mutation_handler")
    changed = mutate_function(source, "tenant_mutation_handler",
        "g_auto (WylDaemonPolicyWrite) write = { 0 };",
        "{ g_auto (WylDaemonPolicyWrite) write = { 0 };")
    return mutate_function(changed, "tenant_mutation_handler",
        acquire, acquire + " }")

def move_append_acquire_to_forget(source):
    start = source.index("facts_route_handler (")
    first = source.index("g_auto (WylDaemonPolicyWrite) write", start)
    second = source.index("g_auto (WylDaemonPolicyWrite) write", first + 1)
    statement = acquire_statement(source, "facts_route_handler", 1)
    acquire = source.index(statement, second)
    acquire_end = acquire + len(statement)
    chunk = source[second:acquire_end]
    changed = source[:second] + "wyrelog_error_t rc = WYRELOG_E_OK;" + source[acquire_end:]
    insert = changed.index("wyl_fact_store_forget (", start)
    return changed[:insert] + chunk + "\n    " + changed[insert:]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("guard")
    parser.add_argument("root")
    parser.add_argument("--build-root", required=True)
    parser.add_argument("--compiler-id", required=True)
    parser.add_argument("--define", action="append", default=[])
    parser.add_argument("compiler", nargs="+")
    ns = parser.parse_args()
    compiler = ns.compiler[1:] if ns.compiler[:1] == ["--"] else ns.compiler
    guard_spec = importlib.util.spec_from_file_location("authority_guard", ns.guard)
    guard_module = importlib.util.module_from_spec(guard_spec)
    guard_spec.loader.exec_module(guard_module)
    synthetic_db.windows_split = guard_module.split_windows
    synthetic_db.is_daemon_http_output = guard_module.is_daemon_http_output
    invoke.module = guard_module
    invoke.real_root = Path(ns.root).resolve()
    invoke.real_build_root = Path(ns.build_root).resolve()
    invoke.real_compiler_id = ns.compiler_id
    check_inherited_system_includes(guard_module, ns.compiler_id, compiler)
    source = (Path(ns.root) / "wyrelog/daemon/http.c").read_text(encoding="utf-8")
    test_source = (Path(ns.root) /
        "tests/test-daemon-http-decide.c").read_text(encoding="utf-8")
    tenant_acquire = acquire_statement(source, "tenant_mutation_handler")
    facts_publication_acquire = acquire_statement(source,
        "facts_route_handler", 1)
    test_configure_acquire = acquire_statement(source,
        "wyl_daemon_http_configure_tenant_for_test")
    # The production fixture goes through the real command line, so the
    # argument parsing and exit-status path that meson's gate runs stays
    # covered; the raw-only and missing-entry runs below do the same for
    # the other arm and for a rejection.  Every fixture after that runs the
    # guard in this process.
    if invoke(ns.guard, ns.root, ns.compiler_id, compiler, ns.define,
              build_root=ns.build_root, in_process=False).returncode:
        raise SystemExit("production fixture rejected")
    for enabled in (False, True):
        result = invoke(ns.guard, ns.root, ns.compiler_id, compiler, ns.define,
            extra=(fact_store_flag(ns.compiler_id, enabled),))
        if result.returncode:
            state = "enabled" if enabled else "disabled"
            raise SystemExit(f"fact-store {state} active inventory rejected: "
                + result.stderr.strip())
    # CI records `sccache cc` as the compiler, and a guard that runs long
    # after the build would restart an idle sccache server against a cache
    # backend that may refuse it.  The guard must preprocess with the
    # compiler alone, so a launcher that cannot run leaves the verdict
    # unchanged.  Each spelling names a path that does not exist.
    with tempfile.TemporaryDirectory(prefix="wyrelog-launcher-") as missing:
        bare = (compiler[1:] if guard_module.is_compiler_launcher(compiler[0])
                and len(compiler) > 1 else compiler)
        for launcher in ("sccache", "ccache", "SCCACHE.EXE"):
            launched = [str(Path(missing) / launcher)] + list(bare)
            result = invoke(ns.guard, ns.root, ns.compiler_id, launched,
                ns.define)
            if result.returncode:
                raise SystemExit(f"{launcher} launcher reached the "
                    "preprocessor: " + result.stderr.strip())
        unknown = [str(Path(missing) / "distcc")] + list(bare)
        if invoke(ns.guard, ns.root, ns.compiler_id, unknown,
                  ns.define).returncode == 0:
            raise SystemExit("guard stripped a token that is not a cache "
                "launcher")
    graph_route = (
        '  wyl_daemon_http_add_exact_handler (server, "/graphs/create",\n'
        "      graph_create_handler, ctx, NULL);")
    with tempfile.TemporaryDirectory(prefix="wyrelog-empty-compile-db-") as empty:
        raw = subprocess.run([sys.executable, ns.guard, ns.root, "--raw-only"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if raw.returncode: raise SystemExit("raw-only no-entry fixture rejected")
        missing = subprocess.run([sys.executable, ns.guard, ns.root,
            "--build-root", empty, "--compiler-id", ns.compiler_id],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if missing.returncode == 0: raise SystemExit("enabled missing-entry fixture accepted")

    fixtures = {
        "legacy-mutex": source + "\npolicy_mutation_lock\n",
        "wrong-lock": source + "\ng_mutex_lock (&other->lock);\n",
        "missing-handler": source.replace("tenant_mutation_handler (", "tenant_mutation_removed (", 1),
        "duplicate-acquire": mutate_function(source, "tenant_mutation_handler",
            tenant_acquire, tenant_acquire + "\n  " + tenant_acquire),
        "duplicate-owner-id": mutate_function(source, "graph_create_handler",
            "WYL_DAEMON_POLICY_WRITE_OWNER_GRAPH_CREATE",
            "WYL_DAEMON_POLICY_WRITE_OWNER_TENANT"),
        "owner-table-numeric-alias": source.replace(
            "X (GRAPH_CREATE, graph_create)",
            "X (TENANT, graph_create)", 1),
        "owner-table-reordered": source.replace(
            "X (GRAPH_CREATE, graph_create) \\\n  X (GRAPH_SEAL, graph_seal)",
            "X (GRAPH_SEAL, graph_seal) \\\n  X (GRAPH_CREATE, graph_create)", 1),
        "recover-acquire-removed": mutate_function(source,
            "service_credential_operation_recover_execute",
            "wyl_daemon_policy_write_acquire", "recover_acquire_removed"),
        "recover-raw-store-getter": mutate_function(source,
            "service_credential_operation_recover_execute", "write.store",
            "wyl_handle_get_policy_store (ctx->handle)"),
        "recover-manual-clear": mutate_function(source,
            "service_credential_operation_recover_execute",
            "management_reauthorize_inside_write (&reauthorization, actor);",
            "management_reauthorize_inside_write (&reauthorization, actor);\n"
            "  wyl_daemon_policy_write_clear (&write);"),
        "rotation-key-acquire-removed": mutate_function(source,
            "wyl_daemon_http_context_rotate_access_token_key",
            "wyl_daemon_policy_write_acquire", "rotation_key_acquire_removed"),
        "inactive-acquire": mutate_function(source, "tenant_mutation_handler",
            tenant_acquire, "#if 0\n  " + tenant_acquire + "\n#endif"),
        "mutation-before-acquire": mutate_function(source, "tenant_mutation_handler",
            "rc = " + tenant_acquire,
            "rc = wyl_policy_store_create_tenant "
            "(write.store, tenant, NULL);\n"
            "  rc = " + tenant_acquire),
        "manual-clear": source.replace(
            "set_tenant_mutation_json (msg, ctx, tenant, changed,",
            "wyl_daemon_policy_write_clear (&write);\n"
            "  set_tenant_mutation_json (msg, ctx, tenant, changed,", 1),
        "implicit-auto-only": mutate_function(source,
            "wyl_daemon_http_context_rotate_access_token_key",
            "  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)\n"
            "    rc = wyl_daemon_policy_write_finish_result (&write, rc);\n", ""),
        "error-response-before-finalize": mutate_function(source,
            "set_json_error",
            "wyrelog_error_t cleanup_rc = "
            "wyl_daemon_policy_write_finalize_for_response",
            "attach_request_id_header (msg);\n  wyrelog_error_t cleanup_rc = "
            "wyl_daemon_policy_write_finalize_for_response"),
        "store-use-after-finalize": mutate_function(source,
            "tenant_mutation_handler",
            "rc = wyl_daemon_policy_write_record_primary (&write, rc);",
            "rc = wyl_daemon_policy_write_record_primary (&write, rc);\n"
            "      (void) wyl_daemon_policy_write_finalize (&write);\n"
            "      (void) wyl_policy_store_set_tenant_sealed "
            "(write.store, tenant, FALSE);"),
        "finalize-before-engine-close": mutate_function(source,
            "mfa_enroll_confirm_handler",
            "    g_clear_pointer (&engine_session, wyl_engine_session_release);\n"
            "  }\n  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)\n"
            "    rc = wyl_daemon_policy_write_record_primary (&write, rc);",
            "    if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)\n"
            "      (void) wyl_daemon_policy_write_finalize (&write);\n"
            "    g_clear_pointer (&engine_session, wyl_engine_session_release);\n"
            "  }\n  if (write.state == WYL_DAEMON_POLICY_WRITE_ACTIVE)\n"
            "    rc = wyl_daemon_policy_write_record_primary (&write, rc);"),
        "raw-store-getter": mutate_function(source,
            "mutate_tenant_lifecycle_publication",
            "wyl_policy_store_create_tenant (store, publication->tenant,",
            "wyl_policy_store_create_tenant "
            "(wyl_handle_get_policy_store (NULL), publication->tenant,"),
        "tenant-delete-missing": mutate_function(source,
            "tenant_mutation_handler", "if (g_strcmp0 (action",
            "if (g_strcmp0_disabled (action"),
        "facts-one-branch": mutate_function(source, "facts_route_handler",
            facts_publication_acquire,
            "wyl_daemon_policy_write_acquire_removed (ctx, msg, &write);"),
        "outside-mutator": source + "\nvoid bad(void){ wyl_perm_grant (NULL, NULL); }\n",
        "outside-commit-fact-mutation": source +
            "\nvoid bad(void){ wyl_handle_commit_fact_mutation "
            "(NULL, NULL, NULL, NULL, NULL, NULL, NULL); }\n",
        "outside-fact-append-batch-delta": source +
            "\nvoid bad(void){ wyl_fact_store_append_batch_delta "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "outside-fact-retract-batch-delta": source +
            "\nvoid bad(void){ wyl_fact_store_retract_batch_delta "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "outside-fact-update-batch-delta": source +
            "\nvoid bad(void){ wyl_fact_store_update_batch_delta "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "outside-fact-update-graph-batches-delta": source +
            "\nvoid bad(void){ wyl_fact_store_update_graph_batches_delta "
            "(NULL, NULL, 0, NULL, NULL); }\n",
        "outside-commit-fact-graph-update": source +
            "\nvoid bad(void){ wyl_handle_commit_fact_graph_update "
            "(NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL); }\n",
        "outside-create-tenant": source +
            "\nvoid bad(void){ wyl_policy_store_create_tenant "
            "(NULL, NULL, NULL); }\n",
        "outside-generic-publication": source +
            "\nvoid bad(void){ wyl_engine_session_run_committed_publication "
            "(NULL, NULL, NULL, NULL, NULL, NULL, NULL); }\n",
        "publication-callback-acquire": mutate_function(source,
            "mutate_tenant_lifecycle_publication",
            "TenantLifecyclePublication *publication = data;",
            "TenantLifecyclePublication *publication = data;\n"
            "  (void) wyl_daemon_policy_write_acquire "
            "(NULL, NULL, 0, NULL);"),
        "other-preauth-recovery-write-user": mutate_function(source,
            "tenant_recovery_claim",
            "if (out_descriptor != NULL)",
            "(void) wyl_daemon_policy_write_acquire "
            "(NULL, NULL, 0, NULL);\n  if (out_descriptor != NULL)"),
        "shadow-write": mutate_function(source, "tenant_mutation_handler",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };\n"
            "  WylDaemonPolicyWrite write;"),
        "graph-mutation-on-acquire-failure": mutate_function(source,
            "graph_create_handler", "if (rc == WYRELOG_E_OK)",
            "if (rc != WYRELOG_E_OK)"),
        "mutation-after-result": mutate_function(source,
            "graph_create_handler",
            "set_graph_mutation_json (msg, tenant, graph, \"created\", TRUE);",
            "set_graph_mutation_json (msg, tenant, graph, \"created\", TRUE);\n"
            "  (void) wyl_policy_store_create_fact_graph "
            "(write.store, &opts, NULL);"),
        "nested-write-scope": nested_write_scope(source),
        # In-function fixtures pin facts_route_handler's frozen token tree:
        # each is rejected with "token freeze mismatch", so they are freeze
        # canaries rather than semantic assertions about the thing their name
        # describes.  The six "outside-*" fact fixtures above are the ones
        # that exercise the MUTATORS ownership rule.
        "missing-commit-entry": mutate_function(source, "facts_route_handler",
            "rc = wyl_handle_commit_fact_mutation (ctx->handle",
            "rc = wyl_handle_commit_fact_removed (ctx->handle"),
        "missing-retract-op": mutate_function(source, "facts_route_handler",
            "WYL_FACT_STORE_OP_RETRACT : WYL_FACT_STORE_OP_ASSERT",
            "WYL_FACT_STORE_OP_ASSERT : WYL_FACT_STORE_OP_ASSERT"),
        "raw-lookup-getter": mutate_function(source,
            "schema_register_handler", "lookup_fact_graph (write.store",
            "lookup_fact_graph (wyl_handle_get_policy_store (ctx->handle)"),
        "raw-load-getter": mutate_function(source, "facts_route_handler",
            "wyl_policy_store_load_fact_relation_schema_columns\n"
            "        (write.store",
            "wyl_policy_store_load_fact_relation_schema_columns\n"
            "        (wyl_handle_get_policy_store (ctx->handle)"),
        "raw-validate-getter": mutate_function(source, "facts_route_handler",
            "wyl_fact_schema_validate_batch (write.store",
            "wyl_fact_schema_validate_batch "
            "(wyl_handle_get_policy_store (ctx->handle)"),
        "empty-success-guard": mutate_function(source,
            "graph_create_handler",
            "if (rc == WYRELOG_E_OK)\n    rc = wyl_policy_store_create_fact_graph",
            "if (rc == WYRELOG_E_OK) {}\n  rc = wyl_policy_store_create_fact_graph"),
        "append-acquire-in-forget-sibling": move_append_acquire_to_forget(source),
        "unconditional-fact-selector": mutate_function(source,
            "facts_route_handler",
            "wyl_fact_store_op_t store_op = (op == FACT_HTTP_OP_RETRACT) ?",
            "wyl_fact_store_op_t store_op = (TRUE) ?"),
        "pre-acquire-raw-store-alias": mutate_function(source,
            "tenant_mutation_handler",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "wyl_policy_store_t *store = wyl_handle_get_policy_store "
            "(ctx->handle);\n  g_auto (WylDaemonPolicyWrite) write = { 0 };").replace(
            "wyl_policy_store_create_tenant (write.store",
            "wyl_policy_store_create_tenant (store", 1),
        "reverse-ctx-lock": mutate_function(source, "tenant_mutation_handler",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "g_mutex_lock (&ctx->lock);\n"
            "  g_auto (WylDaemonPolicyWrite) write = { 0 };"),
        "direct-permission-unconditional-selector": mutate_function(source,
            "direct_permission_mutation_handler", "if (grant)", "if (TRUE)"),
        "role-unconditional-selector": mutate_function(source,
            "role_membership_mutation_handler", "if (grant)", "if (TRUE)"),
        "tenant-seal-disabled-selector": mutate_function(source,
            "tenant_mutation_handler",
            "gboolean sealing = g_strcmp0 (action, \"seal\") == 0;",
            "gboolean sealing = FALSE;"),
        "path-dependent-ctx-lock": mutate_function(source,
            "direct_permission_mutation_handler",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };\n"
            "  if (grant) g_mutex_lock (&ctx->lock);\n"
            "  if (!grant) g_mutex_unlock (&ctx->lock);"),
        "trylock-across-write": mutate_function(source,
            "tenant_mutation_handler",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };\n"
            "  (void) g_mutex_trylock (&ctx->lock);"),
        "pre-acquire-supporting-store-alias": mutate_function(source,
            "direct_permission_mutation_handler",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "wyl_policy_store_t *store = wyl_handle_get_policy_store "
            "(ctx->handle);\n  g_auto (WylDaemonPolicyWrite) write = { 0 };").replace(
            "ensure_policy_permission_exists (msg, write.store, perm)",
            "ensure_policy_permission_exists (msg, store, perm)", 1),
        "test-tenant-seam-production-visible": source.replace(
            "#ifdef WYL_TEST_DAEMON_HTTP", "#if 1", 1),
        "test-tenant-seam-duplicate-acquire": mutate_function(source,
            "wyl_daemon_http_configure_tenant_for_test",
            test_configure_acquire,
            test_configure_acquire + "\n  " + test_configure_acquire),
        "test-tenant-seam-missing-create": mutate_function(source,
            "wyl_daemon_http_configure_tenant_for_test",
            "wyl_policy_store_create_tenant", "tenant_create_removed"),
        "test-tenant-seam-raw-store": mutate_function(source,
            "wyl_daemon_http_configure_tenant_for_test", "write.store",
            "wyl_handle_get_policy_store (ctx->handle)"),
        "test-tenant-seam-mutator-alias": mutate_function(source,
            "wyl_daemon_http_configure_tenant_for_test",
            "g_auto (WylDaemonPolicyWrite) write = { 0 };",
            "void *alias = wyl_policy_store_set_tenant_sealed;\n"
            "  g_auto (WylDaemonPolicyWrite) write = { 0 };"),
        "string-literal-change": mutate_function(source,
            "graph_create_handler", '"created"', '"created_changed"'),
        "malformed-delimiter": source + "\nvoid malformed( {\n",
        "duplicate-function": source +
            "\nstatic void tenant_mutation_handler(void) { return; }\n",
        "disabled-branch-change": mutate_function(source,
            "facts_quota_handler", '"fact_store_disabled"',
            '"fact_store_disabled_changed"'),
        "conditional-directive-change": source.replace(
            "if (!wyl_policy_store_tenant_id_is_valid (tenant) ||\n"
            "#ifdef WYL_HAS_FACT_STORE",
            "if (!wyl_policy_store_tenant_id_is_valid (tenant) ||\n"
            "#if defined(WYL_HAS_FACT_STORE)", 1),
        "storage-class-change": source.replace(
            "static void\ntenant_mutation_handler (",
            "void\ntenant_mutation_handler (", 1),
        "return-type-change": source.replace(
            "static gboolean\nensure_policy_permission_exists (",
            "static int\nensure_policy_permission_exists (", 1),
        "tenant-wrapper-reverse-call": mutate_function(source,
            "tenant_create_handler", '"create"', '"seal"'),
        "permission-wrapper-ctx-lock": mutate_function(source,
            "policy_permission_grant_handler",
            "direct_permission_mutation_handler (",
            "g_mutex_lock (&ctx->lock);\n  direct_permission_mutation_handler ("),
        "role-wrapper-ctx-lock": mutate_function(source,
            "policy_role_revoke_handler",
            "role_membership_mutation_handler (",
            "g_mutex_unlock (&ctx->lock);\n  role_membership_mutation_handler ("),
        "helper-direct-handler-call": source +
            "\nvoid bad_helper(void) { graph_create_handler "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "helper-calls-tenant-wrapper": source +
            "\nvoid bad_helper(void) { tenant_create_handler "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "helper-calls-permission-wrapper": source +
            "\nvoid bad_helper(void) { policy_permission_grant_handler "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "handler-function-pointer-alias": source +
            "\nvoid *handler_alias = graph_create_handler;\n",
        "wrapper-function-pointer-alias": source +
            "\nvoid *wrapper_alias = policy_role_grant_handler;\n",
        "graph-route-deleted": source.replace(graph_route, "", 1),
        "graph-route-duplicated": source.replace(
            graph_route, graph_route + "\n" + graph_route, 1),
        "graph-route-raw-soup": source.replace(
            "wyl_daemon_http_add_exact_handler (server, \"/graphs/create\"",
            "soup_server_add_handler (server, \"/graphs/create\"", 1),
        "graph-route-raw-singleton": source.replace(
            "wyl_daemon_http_add_exact_handler (server, \"/graphs/create\"",
            "wyl_daemon_http_add_singleton_handler "
            "(server, \"/graphs/create\"", 1),
        "graph-route-prefix": source.replace(
            "wyl_daemon_http_add_exact_handler (server, \"/graphs/create\"",
            "wyl_daemon_http_add_prefix_handler (server, \"/graphs/create\"",
            1),
        "self-arm-route-prefix": source.replace(
            "wyl_daemon_http_add_exact_handler (server,\n"
            "      \"/service-management-authority/arm\"",
            "wyl_daemon_http_add_prefix_handler (server,\n"
            "      \"/service-management-authority/arm\"", 1),
        "self-arm-route-wrong-callback": source.replace(
            '"/service-management-authority/arm",\n'
            "      service_management_authority_arm_handler, ctx, NULL",
            '"/service-management-authority/arm",\n'
            "      graph_create_handler, ctx, NULL", 1),
        "facts-route-exact": source.replace(
            "wyl_daemon_http_add_prefix_handler (server, \"/facts\"",
            "wyl_daemon_http_add_exact_handler (server, \"/facts\"", 1),
        "graph-route-api-alias": (
            "#define LOCKED_ROUTE wyl_daemon_http_add_exact_handler\n"
            + source.replace(
                "wyl_daemon_http_add_exact_handler "
                "(server, \"/graphs/create\"",
                "LOCKED_ROUTE (server, \"/graphs/create\"", 1)),
        "graph-route-wrong-owner": (
            source.replace(graph_route, "", 1)
            + "\nvoid bad_route_owner(void) {\n" + graph_route + "\n}\n"),
        "graph-route-wrong-data": source.replace(
            "graph_create_handler, ctx, NULL",
            "graph_create_handler, NULL, NULL", 1),
        "graph-route-wrong-destroy": source.replace(
            "graph_create_handler, ctx, NULL",
            "graph_create_handler, ctx, g_free", 1),
        "tenant-route-path-change": source.replace(
            '"/tenants/create",\n      tenant_create_handler',
            '"/tenants/other",\n      tenant_create_handler', 1),
        "tenant-route-wrapper-swap": source.replace(
            '"/tenants/create",\n      tenant_create_handler',
            '"/tenants/create",\n      tenant_seal_handler', 1),
        "inactive-audit-legacy-mutex": source +
            "\n#ifndef WYL_HAS_AUDIT\npolicy_mutation_lock\n#endif\n",
        "inactive-acquire-alias": source +
            "\n#if 0\nvoid *inactive_alias = "
            "wyl_daemon_policy_write_acquire;\n#endif\n",
        "directive-acquire-alias": source +
            "\n#define INACTIVE_ACQUIRE wyl_daemon_policy_write_acquire\n",
        "cat-locked-wrapper": source +
            "\n#define CAT_INNER(a, b) a ## b\n"
            "#define CAT(a, b) CAT_INNER(a, b)\n"
            "void bad_helper(void) { CAT(tenant_, create_handler) "
            "(NULL, NULL, NULL, NULL, NULL); }\n",
        "wyrelog-ok-redefine": source +
            "\n#undef WYRELOG_E_OK\n#define WYRELOG_E_OK 17\n"
            "int dummy_status = WYRELOG_E_OK;\n",
        "true-redefine": "#define TRUE FALSE\n" + source,
        "acquire-alias": source +
            "\nvoid *acquire_alias = wyl_daemon_policy_write_acquire;\n",
        "mutator-alias": source +
            "\nvoid *mutator_alias = wyl_policy_store_create_tenant;\n",
        "mutex-alias": source + "\nvoid *mutex_alias = g_mutex_lock;\n",
    }
    with tempfile.TemporaryDirectory(prefix="wyrelog-daemon-guard-test-") as tmp:
        fixture_root = Path(tmp)
        target = fixture_root / "wyrelog/daemon/http.c"
        target.parent.mkdir(parents=True)
        test_target = fixture_root / "tests/test-daemon-http-decide.c"
        test_target.parent.mkdir(parents=True)
        test_target.write_text(test_source, encoding="utf-8")
        manifest = fixture_root / "tools/daemon-policy-write-authority.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text((Path(ns.root) /
            "tools/daemon-policy-write-authority.json").read_text(
            encoding="utf-8"), encoding="utf-8")
        target.write_text(source, encoding="utf-8")
        obj_build = synthetic_db(fixture_root, invoke.real_root,
            invoke.real_build_root, ns.compiler_id, compiler, ns.define)
        obj_db = json.loads((obj_build / "compile_commands.json").read_text(encoding="utf-8"))
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  build_root=obj_build).returncode:
            raise SystemExit("native compile entry fixture rejected")

        matrix_fixtures = {
            "missing-owner-row": test_source.replace(
                '{5, "graph_seal",', '{5, "graph_seal_removed",', 1),
            "single-fault-mode": test_source.replace(
                "mode < POLICY_WRITE_OWNER_FAULT_MODE_COUNT",
                "mode < 1", 1),
            "missing-acquire-fault": test_source.replace(
                "wyl_daemon_http_fail_next_policy_write_acquire_for_test",
                "owner_fault_acquire_removed", 1),
            "missing-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "  gint all_owner_fault_rc = 0;", 1),
            "windows-live-service-invocation": test_source.replace(
                "#ifndef G_OS_WIN32\n"
                "  /* This matrix provisions POSIX owner-mode fact roots.",
                "#ifdef G_OS_WIN32\n"
                "  /* This matrix provisions POSIX owner-mode fact roots.", 1),
            "windows-broadened-service-invocation": test_source.replace(
                "#ifndef G_OS_WIN32\n"
                "  /* This matrix provisions POSIX owner-mode fact roots.",
                "#if 1\n"
                "  /* This matrix provisions POSIX owner-mode fact roots.", 1),
            "dead-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "#if 0\n  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();\n#endif", 1),
            "wrong-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "  gint all_owner_fault_rc = "
                "check_policy_write_actual_owner_finalize_contract ();", 1),
            "comment-only-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "  gint all_owner_fault_rc = 0;\n"
                "  /* check_policy_write_all_owner_faults (); */", 1),
            "alternate-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "#if 1\n  gint all_owner_fault_rc = 0;\n#else\n"
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();\n#endif", 1),
            "comment-alternate-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "  /* gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults (); */\n"
                "#if 1\n  gint all_owner_fault_rc = 0;\n#else\n"
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();\n#endif", 1),
            "spliced-comment-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "  // matrix call disabled by line splice \\\n"
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();\n"
                "  gint all_owner_fault_rc = 0;", 1),
            "literal-directive-service-invocation": test_source.replace(
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();",
                "#if 1\n  gint all_owner_fault_rc = 0;\n#else\n"
                "  const gchar *directive_spoof = \"\\\n"
                "#endif\\\n#endif\\\n\";\n"
                "#ifdef WYL_HAS_FACT_STORE\n"
                "  gint all_owner_fault_rc = "
                "check_policy_write_all_owner_faults ();\n"
                "#endif\n#endif", 1),
        }
        for name, text in matrix_fixtures.items():
            if text == test_source:
                raise SystemExit(f"owner fault matrix anchor missing: {name}")
            test_target.write_text(text, encoding="utf-8")
            if invoke(ns.guard, fixture_root, ns.compiler_id, compiler,
                      ns.define, raw_only=True).returncode == 0:
                raise SystemExit(
                    f"guard accepted owner fault matrix fixture: {name}")
        test_target.write_text(test_source, encoding="utf-8")

        hidden_acquire = acquire_statement(source, "graph_create_handler")
        hidden_source = mutate_function(source, "graph_create_handler",
            "wyrelog_error_t rc = " + hidden_acquire,
            "wyrelog_error_t rc = WYRELOG_E_INTERNAL;\n"
            "#ifndef WYL_HIDE_ACTIVE_WRITE_OWNER\n  rc = "
            + hidden_acquire + "\n#endif")
        target.write_text(hidden_source, encoding="utf-8")
        generated = invoke(ns.guard, fixture_root, ns.compiler_id, compiler,
            ns.define, raw_only=True, print_candidate=True)
        if generated.returncode:
            raise SystemExit("conditional owner fixture raw inventory rejected: "
                + generated.stderr.strip())
        manifest.write_text(generated.stdout, encoding="utf-8")
        hidden_flags = (fact_store_flag(ns.compiler_id, True),
            "/DWYL_HIDE_ACTIVE_WRITE_OWNER=1" if ns.compiler_id in
            ("clang-cl", "msvc") else "-DWYL_HIDE_ACTIVE_WRITE_OWNER=1")
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=hidden_flags).returncode == 0:
            raise SystemExit("active inventory accepted conditionally hidden owner")
        target.write_text(source, encoding="utf-8")
        manifest.write_text((Path(ns.root) /
            "tools/daemon-policy-write-authority.json").read_text(
            encoding="utf-8"), encoding="utf-8")
        valid_entry = json.loads(json.dumps(obj_db[0]))
        near_misses = {
            "prefixed-target": "/tmp/" + valid_entry["output"],
            "helper-target": valid_entry["output"].replace(
                "wyrelogd.p/", "wyrelogd-helper.p/").replace(
                "wyrelogd.exe.p/", "wyrelogd-helper.exe.p/"),
            "wrong-object": valid_entry["output"] + ".bak",
            "cross-dialect-target": (
                "wyrelog/wyrelogd.p/daemon_http.c.o"
                if ns.compiler_id in ("clang-cl", "msvc")
                else "wyrelog/wyrelogd.exe.p/daemon_http.c.obj"),
        }
        for label, output in near_misses.items():
            entry = json.loads(json.dumps(valid_entry))
            entry["output"] = output
            expect_compile_db_rejected(ns.guard, fixture_root, ns.compiler_id,
                compiler, obj_build, [entry], label)
        expect_compile_db_rejected(ns.guard, fixture_root, ns.compiler_id,
            compiler, obj_build, [valid_entry, json.loads(json.dumps(valid_entry))],
            "duplicate-target")
        (obj_build / "compile_commands.json").write_text(
            json.dumps([valid_entry]), encoding="utf-8")
        # Most mutations exercise raw token-tree invariants and do not need a
        # compiler process. Keep only fixtures whose outcome depends on
        # conditional compilation or macro expansion on the active path in
        # the expensive preprocessed pass.
        preprocessed_fixtures = {
            "inactive-acquire", "conditional-directive-change",
            "test-tenant-seam-production-visible", "inactive-acquire-alias",
            "directive-acquire-alias", "true-redefine",
        }
        source_tokens = guard_module.lex(source, preserve_pp=True)
        for name, text in fixtures.items():
            if text == source:
                raise SystemExit(
                    f"negative fixture anchor missing: {name}")
            # A fixture whose anchor lands inside a comment changes the text
            # but not the token tree, so the guard cannot see it and would
            # silently stop covering whatever the fixture claims to pin.
            try:
                mutated_tokens = guard_module.lex(text, preserve_pp=True)
            except guard_module.GuardError:
                mutated_tokens = None
            if mutated_tokens == source_tokens:
                raise SystemExit(
                    f"negative fixture anchor is not in active code: {name}")
            target.write_text(text, encoding="utf-8")
            if invoke(ns.guard, fixture_root, ns.compiler_id, compiler,
                      ns.define, raw_only=name not in preprocessed_fixtures).returncode == 0:
                raise SystemExit(f"guard accepted negative fixture: {name}")
        # The in-process runner stands in for the command line on every
        # fixture above, so its verdict and diagnostic for a rejection must
        # be the ones the command line gives.
        target.write_text(fixtures["legacy-mutex"], encoding="utf-8")
        direct = invoke(ns.guard, fixture_root, ns.compiler_id, compiler,
            ns.define, raw_only=True, in_process=False)
        cached = invoke(ns.guard, fixture_root, ns.compiler_id, compiler,
            ns.define, raw_only=True)
        if direct.returncode == 0 or (direct.returncode, direct.stderr) != (
                cached.returncode, cached.stderr):
            raise SystemExit("in-process guard verdict differs from the "
                f"command line: {direct.returncode} {direct.stderr.strip()!r}"
                f" vs {cached.returncode} {cached.stderr.strip()!r}")
        target.write_text(source + "\nvoid macro_helper(void) { LOCKED "
            "(NULL, NULL, NULL, NULL, NULL); }\n", encoding="utf-8")
        define_flag = "/DLOCKED=tenant_create_handler" if ns.compiler_id in ("clang-cl", "msvc") else "-DLOCKED=tenant_create_handler"
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=(define_flag,)).returncode == 0:
            raise SystemExit("guard accepted compile-define handler alias")
        forced = fixture_root / "forced-alias.h"
        forced.write_text("#define LOCKED tenant_create_handler\n", encoding="utf-8")
        forced_flags = (("/FI" + str(forced),) if ns.compiler_id in ("clang-cl", "msvc")
            else ("-std=c17", "-pthread", "-I" + str(fixture_root),
                "-include", str(forced)))
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=forced_flags).returncode == 0:
            raise SystemExit("guard accepted forced-header handler alias")
        response = fixture_root / "alias.rsp"
        response.write_text("-DLOCKED=tenant_create_handler\n", encoding="utf-8")
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=("@" + str(response),)).returncode == 0:
            raise SystemExit("guard accepted response-file handler alias")
        target.write_text(source, encoding="utf-8")
        actual_cl = ns.compiler_id in ("clang-cl", "msvc")
        harmless = "/DGUARD_SEMANTIC=1" if actual_cl else "-std=c17 -pthread"
        semantic_response = fixture_root / "semantic.rsp"
        semantic_response.write_text(harmless + "\n", encoding="utf-8")
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=("@" + str(semantic_response),)).returncode:
            raise SystemExit("guard rejected semantic response file")
        crlf_response = fixture_root / "semantic-crlf.rsp"
        crlf_response.write_bytes((("/DGUARD_CRLF=1" if actual_cl
            else "-std=c17\r\n-pthread") + "\r\n").encode())
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=("@" + str(crlf_response),)).returncode:
            raise SystemExit("guard rejected CRLF semantic response file")
        crlf_alias = fixture_root / "alias-crlf.rsp"
        crlf_alias.write_bytes(b"-DLOCKED=tenant_create_handler\r\n")
        target.write_text(source + "\nvoid macro_helper(void) { LOCKED "
            "(NULL, NULL, NULL, NULL, NULL); }\n", encoding="utf-8")
        if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                  extra=("@" + str(crlf_alias),)).returncode == 0:
            raise SystemExit("guard accepted CRLF response-file alias")
        nested_dir = fixture_root / "nested"
        nested_dir.mkdir()
        (nested_dir / "guard-inner.rsp").write_text(harmless + "\n", encoding="utf-8")
        outer = nested_dir / "outer.rsp"
        outer.write_text("@guard-inner.rsp\n", encoding="utf-8")
        cwd_inner = invoke.real_build_root / "guard-inner.rsp"
        cwd_inner.write_text(("/D" if actual_cl else "-D") +
            "LOCKED=tenant_create_handler\n", encoding="utf-8")
        try:
            if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define,
                      extra=("@" + str(outer),)).returncode == 0:
                raise SystemExit("guard resolved nested response relative to parent")
        finally:
            cwd_inner.unlink(missing_ok=True)
        positives = {
            "whitespace-comment": source.replace(
                "g_auto (WylDaemonPolicyWrite) write = { 0 };",
                "g_auto /* freeze-neutral */ ( WylDaemonPolicyWrite )\n"
                "      write = { 0 };", 1),
            "leading-space-directive": source.replace(
                "if (!wyl_policy_store_tenant_id_is_valid (tenant) ||\n"
                "#ifdef WYL_HAS_FACT_STORE",
                "if (!wyl_policy_store_tenant_id_is_valid (tenant) ||\n"
                "   #ifdef WYL_HAS_FACT_STORE", 1),
        }
        for name, text in positives.items():
            target.write_text(text, encoding="utf-8")
            result = invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define)
            if result.returncode:
                raise SystemExit(f"guard rejected neutral fixture: {name}: {result.stderr.strip()}")
        target.write_text(source, encoding="utf-8")
        baseline = json.loads(manifest.read_text(encoding="utf-8"))
        manifest_cases = {}
        extra = dict(baseline); extra["extra"] = True; manifest_cases["extra"] = json.dumps(extra)
        missing = dict(baseline); del missing["aggregate"]; manifest_cases["missing"] = json.dumps(missing)
        changed = dict(baseline); changed["rationale"] = "changed"; manifest_cases["rationale"] = json.dumps(changed)
        bad_type = dict(baseline); bad_type["aggregate"] = 1; manifest_cases["digest-type"] = json.dumps(bad_type)
        directive_tamper = json.loads(json.dumps(baseline))
        directive_tamper["directives"]["sha256"] = "0" * 64
        manifest_cases["directive-hash"] = json.dumps(directive_tamper)
        manifest_cases["duplicate"] = re.sub(
            r'"version"\s*:\s*1', '"version":1,"version":1',
            manifest.read_text(encoding="utf-8"), count=1)
        original_manifest = manifest.read_text(encoding="utf-8")
        for name, text in manifest_cases.items():
            manifest.write_text(text, encoding="utf-8")
            if invoke(ns.guard, fixture_root, ns.compiler_id, compiler, ns.define).returncode == 0:
                raise SystemExit(f"guard accepted invalid manifest: {name}")
        manifest.write_text(original_manifest, encoding="utf-8")
        if True:
            fake = fixture_root / "clang-cl"
            assert "MODE='cl'" in fake_clang_script(compiler, True)
            assert "MODE='gnu'" in fake_clang_script(compiler, False)
            fake.write_text(fake_clang_script(compiler, actual_cl), encoding="utf-8")
            fake.chmod(0o755)
            target.write_text(source, encoding="utf-8")
            fake_command = [sys.executable, str(fake)]
            count_path = fixture_root / "fake-compiler-count"
            old_count = os.environ.get("WYL_FAKE_COMPILER_COUNT")
            os.environ["WYL_FAKE_COMPILER_COUNT"] = str(count_path)
            try:
                if invoke(ns.guard, fixture_root, "clang-cl", fake_command,
                          ns.define).returncode:
                    raise SystemExit("clang-cl preprocessing dialect rejected")
            finally:
                if old_count is None:
                    os.environ.pop("WYL_FAKE_COMPILER_COUNT", None)
                else:
                    os.environ["WYL_FAKE_COMPILER_COUNT"] = old_count
            if count_path.read_text(encoding="utf-8").count("\n") != 1:
                raise SystemExit("baseline guard launched fake compiler more than once")
            command_build = synthetic_db(fixture_root, invoke.real_root,
                invoke.real_build_root, "clang-cl", fake_command, ns.define,
                real_compiler_id=ns.compiler_id)
            command_db = json.loads((command_build / "compile_commands.json").read_text(encoding="utf-8"))
            entry = command_db[0]
            args = entry.pop("arguments")
            args[-3:] = ["/c", str(target), "/Fo" +
                "wyrelog/wyrelogd.exe.p/daemon_http.c.obj"]
            entry["output"] = "wyrelog/wyrelogd.exe.p/daemon_http.c.obj"
            entry["command"] = " ".join('"'+x.replace('"','\\"')+'"' for x in args)
            (command_build / "compile_commands.json").write_text(
                json.dumps(command_db), encoding="utf-8")
            if invoke(ns.guard, fixture_root, "clang-cl", fake_command, ns.define,
                      build_root=command_build).returncode:
                raise SystemExit("Windows command-only .obj entry rejected")
            entry["output"] = "wyrelog/wyrelogd.p/daemon_http.c.o"
            expect_compile_db_rejected(ns.guard, fixture_root, "clang-cl",
                fake_command, command_build, [entry],
                "Windows cross-dialect target")
    module = guard_module
    if module.lex("1+2 1e+2 0x1p-2") != [
            ("number", "1"), ("punct", "+"), ("number", "2"),
            ("number", "1e+2"), ("number", "0x1p-2")]:
        raise SystemExit("pp-number adjacency lexer vector failed")
    if module.split_windows(r'cc "C:\Program Files\x.c" "a\\\"b"') != [
            "cc", r"C:\Program Files\x.c", 'a\\"b']:
        raise SystemExit("Windows command-line parser vector failed")
    if not module.is_daemon_http_output(
            r"wyrelog\wyrelogd.exe.p\daemon_http.c.obj", "clang-cl"):
        raise SystemExit("normalized Windows daemon target vector failed")
    if module.is_daemon_http_output(
            r"other\wyrelog\wyrelogd.exe.p\daemon_http.c.obj", "clang-cl"):
        raise SystemExit("prefixed Windows daemon target vector accepted")
    if module.is_daemon_http_output(
            "wyrelog/wyrelogd.p/daemon_http.c.o", "clang-cl"):
        raise SystemExit("Windows classifier accepted POSIX target")
    if module.is_daemon_http_output(
            "wyrelog/wyrelogd.exe.p/daemon_http.c.obj", "gcc"):
        raise SystemExit("POSIX classifier accepted Windows target")
    print("OK: daemon WRITE-authority guard rejects negative fixtures")

if __name__ == "__main__":
    main()
