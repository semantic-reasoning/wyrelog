fs = import('fs')
python3 = find_program('python3')

# BEGIN duckdb-patch-stack-determinism
test('duckdb-patch-stack-determinism', python3,
  args : [files('test-duckdb-patch-stack-determinism.py'),
    meson.project_source_root()])

test('duckdb-patch-stack-determinism-self-test', python3,
  args : [files('test-duckdb-patch-stack-determinism.py'),
    '--self-test', meson.project_source_root()])

if enable_secure_duckdb_bridge_opt.enabled() and \
    get_option('duckdb_source') == 'subproject'
  if host_machine.system() == 'linux' or \
      host_machine.system() == 'darwin'
    duckdb_patch_tool_name = host_machine.system() == 'darwin' ? 'gpatch' : 'patch'
    duckdb_patch_tool = find_program(duckdb_patch_tool_name, required : true)
    duckdb_patch_archive = meson.project_source_root() / \
      'subprojects/packagecache/duckdb-v2.0.0.tar.gz'
    if not fs.exists(duckdb_patch_archive)
      error('strict DuckDB patch replay requires the resolved pinned archive')
    endif
    test('duckdb-patch-stack-determinism-strict', python3,
      args : [files('test-duckdb-patch-stack-determinism.py'),
        '--strict-apply',
        '--archive', duckdb_patch_archive,
        '--gnu-patch', duckdb_patch_tool.full_path(),
        meson.project_source_root()],
      timeout : 120)
  endif
endif
# END duckdb-patch-stack-determinism

meson_exe = find_program('meson')

test_human_user_store = executable('test-human-user-store',
  'test-human-user-store.c',
  c_args : [
    '-DWYL_HUMAN_PREDECESSOR_SCHEMA="' + meson.project_source_root() / 'tests' / 'fixtures' / 'human-users-predecessor.sql' + '"',
    '-DWYL_LOG_MAX_LEVEL=' + wyrelog_log_max.to_string(),
  ],
  dependencies : [wyrelog_dep, sqlite_dep],
)
test('human-user-store', test_human_user_store)

test('product-install-tree-checker-self-test', python3,
  args : [files('../tools/check-product-install-tree.py'), '--self-test'])
test('product-install-tree-stager-self-test', python3,
  args : [files('../tools/stage-product-install.py'), '--self-test'])
# The product manifest's top-level provider pins must follow the wrap files;
# this needs no build, so bumping one of those wraps without the manifest
# fails here.  The wirelog version and its nested pins need the resolved
# subproject and are checked only by the product-install job.
test('product-install-wrap-pins', python3,
  args : [files('../tools/check-product-install-tree.py'), '--wrap-pins-only'])

test('wyctl-private-tmpdir-runner-self-test', python3,
  args : [files('test-wyctl-private-tmpdir-runner.py'),
    files('run-wyctl-with-private-tmpdir.py')])

# Process cleanup coverage needs no daemon, database, or feature options.
test('e2e-daemon', python3,
  args : [files('test-e2e-daemon.py')],
  timeout : 30,
)

test_offline_backup_manifest = executable('test-fact-offline-backup-manifest',
  'test-fact-offline-backup-manifest.c',
  '../wyrelog/fact/offline-backup-manifest-private.c',
  include_directories : [include_directories('..')],
  dependencies : [glib_dep],
)
test('fact-offline-backup-manifest', test_offline_backup_manifest)

test_duckdb_temp_name = executable('test-duckdb-temp-name',
  'test-duckdb-temp-name.c',
  include_directories : [include_directories('../wyrelog')],
  dependencies : [glib_dep],
)
test('duckdb-temp-name', test_duckdb_temp_name)

test_offline_restore_journal = executable('test-fact-offline-restore-journal',
  'test-fact-offline-restore-journal.c',
  '../wyrelog/fact/offline-backup-manifest-private.c',
  '../wyrelog/fact/offline-restore-journal-private.c',
  '../wyrelog/wyl-id.c',
  include_directories : [include_directories('..'),
    include_directories('../wyrelog')],
  dependencies : [glib_dep, libchronoid_dep],
)
test('fact-offline-restore-journal', test_offline_restore_journal)

test_offline_restore_journal_store = executable(
  'test-fact-offline-restore-journal-store',
  'test-fact-offline-restore-journal-store.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_handle_test_seams_dep, sqlite_dep],
)
test('fact-offline-restore-journal-store',
  test_offline_restore_journal_store)

test_offline_restore_validation = executable(
  'test-fact-offline-restore-validation',
  'test-fact-offline-restore-validation.c',
  '../wyrelog/fact/offline-backup-manifest-private.c',
  '../wyrelog/fact/offline-restore-journal-private.c',
  '../wyrelog/fact/offline-restore-validation-private.c',
  '../wyrelog/wyl-id.c',
  include_directories : [include_directories('..'),
    include_directories('../wyrelog')],
  dependencies : [glib_dep, libchronoid_dep],
)
test('fact-offline-restore-validation', test_offline_restore_validation)

# Boundary checkers read repository sources.  Make an encoding-less read a
# hard error so a checker can never silently fall back to the machine
# locale's codec.  This asserts strictness; it does not change the default.
#
# Coverage is deliberately limited to the tests whose Python was audited and
# annotated by the change that introduced this environment.  Other tests that
# drive $PYTHON heredocs (wyrelogd-healthz, wyrelogd-conf-gate, ...) are not
# covered yet; attach this env to one only together with the audit of its
# Python, otherwise a latent encoding-less read turns into a test failure.
#
# Both variables need Python 3.10 or newer, where PYTHONWARNDEFAULTENCODING
# and the EncodingWarning category were introduced.  Below that the pair is
# inert rather than fatal: the unknown variable is ignored outright and the
# unknown warning category prints "Invalid -W option ignored" on stderr
# without failing the run, so the tests keep passing and merely lose the
# assertion.
python_strict_encoding_env = environment()
python_strict_encoding_env.set('PYTHONWARNDEFAULTENCODING', '1')
python_strict_encoding_env.set('PYTHONWARNINGS', 'error::EncodingWarning')

duckdb_linux_link_dependency_wiring_checker = files(
  'test-duckdb-linux-link-dependency-wiring.py',
)
test('duckdb-linux-link-dependency-wiring', python3,
  args : [
    duckdb_linux_link_dependency_wiring_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
)
test('duckdb-linux-link-dependency-wiring-self-test', python3,
  args : [
    duckdb_linux_link_dependency_wiring_checker,
    '--self-test',
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
)

if host_machine.system() == 'linux' and \
    get_option('duckdb_source') == 'subproject' and \
    get_option('enable_fact_store').enabled() and \
    not enable_secure_duckdb_bridge_opt.enabled()
  test_duckdb_source_offbridge_c_consumer = executable(
    'test-duckdb-source-offbridge-c-consumer',
    'test-duckdb-source-offbridge-c-consumer.c',
    dependencies : duckdb_dep,
    link_language : 'c',
  )
  test('duckdb-source-offbridge-c-consumer',
    test_duckdb_source_offbridge_c_consumer)
  test('duckdb-linux-link-dependency-wiring-generated',
    python3,
    args : [
      duckdb_linux_link_dependency_wiring_checker,
      '--build-root',
      meson.project_build_root(),
      meson.project_source_root(),
    ],
    depends : test_duckdb_source_offbridge_c_consumer,
    env : python_strict_encoding_env,
  )
endif

test('duckdb-dependency-boundary', python3,
  args : [
    meson.current_source_dir() / 'test-duckdb-dependency-boundary.py',
    meson.project_source_root(),
    meson_exe.full_path(),
  ],
  env : python_strict_encoding_env,
  is_parallel : host_machine.system() != 'windows',
  timeout : 600,
)

test('wirelog-dependency-boundary', python3,
  args : [
    meson.current_source_dir() / 'test-wirelog-dependency-boundary.py',
    meson.project_source_root(),
    meson_exe.full_path(),
  ],
  env : python_strict_encoding_env,
  is_parallel : host_machine.system() != 'windows',
  timeout : 600,
)

comment_alignment_checker = files(
  '../tools/check-comment-alignment.sh',
)
# Asserts uncrustify leaves correctly aligned block-comment continuation stars
# alone (#872).  Skips rather than fails when uncrustify is absent, is not the
# pinned version, or the source tree is not a git worktree -- so a contributor
# without the formatter, and a build from an exported tarball, are not blocked.
# The ledger rule in CLAUDE.md already requires the formatter for anyone
# touching a listed file, and check-format.sh --ledger is the hard gate.
test('check-comment-alignment', comment_alignment_checker)

explicit_encoding_checker = files(
  '../tools/check-explicit-encoding.py',
)
test('check-explicit-encoding', python3,
  args : [
    explicit_encoding_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)
test('check-explicit-encoding-self-test', python3,
  args : [
    explicit_encoding_checker,
    '--self-test',
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)

# The macOS skip messages of test-fact-offline-backup-source against
# docs/fact-offline-restore-macos-coverage.md (#1656).  The self-test also
# holds the page's messages to the C source, on every host; the cases
# themselves are run by fact-offline-backup-source-macos-skips.
macos_skip_coverage_checker = files('../tools/check-macos-skip-coverage.py')
test('check-macos-skip-coverage-self-test', python3,
  args : [macos_skip_coverage_checker, '--self-test'],
  env : python_strict_encoding_env,
  timeout : 30,
)

# The suites a GLib test binary is split into must partition it (#1670):
# a suite whose -r names no whole component selects nothing and meson
# reports it as SKIP.  This self-test runs on every host.
glib_test_suites_checker = files('../tools/check-glib-test-suites.py')
test('check-glib-test-suites-self-test', python3,
  args : [glib_test_suites_checker, '--self-test'],
  env : python_strict_encoding_env,
  timeout : 30,
)

feature_test_macro_platform_guard_checker = files(
  'test-feature-test-macro-platform-guard.py',
)
test('feature-test-macro-platform-guard', python3,
  args : [
    feature_test_macro_platform_guard_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
)
test('feature-test-macro-platform-guard-self', python3,
  args : [
    feature_test_macro_platform_guard_checker,
    '--self-test',
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)

platform_skip_guard_checker = files(
  'test-platform-skip-guard.py',
)
test('platform-skip-guard', python3,
  args : [
    platform_skip_guard_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)
test('platform-skip-guard-self', python3,
  args : [
    platform_skip_guard_checker,
    '--self-test',
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)
darwin_restore_bind_wiring_checker = files(
  'test-darwin-restore-bind-wiring.py',
)
test('darwin-restore-bind-wiring', python3,
  args : [
    darwin_restore_bind_wiring_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)
# The self test reruns the whole check once per mutant.  At #1303 U6-10:
# 75.8 seconds alone on one Apple M2 Max, and 78.3 seconds each with three
# copies in parallel there; 120 left too little room for a loaded runner.
# At #1303 U6-11, with the v8 terminal proof's rules: 117.5 seconds alone
# and 137.7 inside the full run on one Apple M2 Max.  At #1303 U6-12, with
# resume_one opened: 117.6 seconds alone and 127.2 inside the full run
# there; with tenant admission's rules too, 117.1 and 126.8; with
# bind-all's and the daemon's tenant resume rules too, 120.0 and 131.3.
# That ran past 300 on the Windows runners, where one check takes about
# 3.8 times as long; with function definitions found only from the lines
# naming them: 39.4 seconds alone on the Apple M2 Max.
test('darwin-restore-bind-wiring-self', python3,
  args : [
    darwin_restore_bind_wiring_checker,
    '--self-test',
  ],
  env : python_strict_encoding_env,
  timeout : 300,
)
# #1303 remount: identities minted and compared through the device lens.
darwin_device_lens_wiring_checker = files(
  'test-darwin-device-lens-wiring.py',
)
test('darwin-device-lens-wiring', python3,
  args : [
    darwin_device_lens_wiring_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)
test('darwin-device-lens-wiring-self', python3,
  args : [
    darwin_device_lens_wiring_checker,
    '--self-test',
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)

posix_errno_capability_pair_checker = files(
  'test-posix-errno-capability-pair.py',
)
test('posix-errno-capability-pair', python3,
  args : [
    posix_errno_capability_pair_checker,
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
)
test('posix-errno-capability-pair-self', python3,
  args : [
    posix_errno_capability_pair_checker,
    '--self-test',
  ],
  env : python_strict_encoding_env,
  timeout : 120,
)

if host_machine.system() != 'windows'
  test_fact_graph_locator_darwin_evidence = executable(
    'test-fact-graph-locator-darwin-evidence',
    'test-fact-graph-locator-darwin-evidence.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep],
  )
  test('fact-graph-locator-darwin-evidence',
    test_fact_graph_locator_darwin_evidence)

  test_posix_errno_capability = executable('test-posix-errno-capability',
    'test-posix-errno-capability.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [glib_dep],
  )

  test('posix-errno-capability', test_posix_errno_capability)
endif

# #1303: on macOS, interposes fstat, fstatat, stat and lstat so a test can
# report a foreign owner for one inode without privileges.  Linked normally:
# dyld applies a loaded image's __DATA,__interpose tuples to every other
# image.  Empty elsewhere.
darwin_foreign_owner = []
if host_machine.system() == 'darwin'
  darwin_foreign_owner = shared_library('darwin-foreign-owner',
    'darwin-foreign-owner.c',
    dependencies : [glib_dep],
    install : false,
  )
  test_fact_graph_locator_macos = executable(
    'test-fact-graph-locator-macos',
    'test-fact-graph-locator-macos.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep],
    link_with : darwin_foreign_owner,
  )
  test('fact-graph-locator-macos', test_fact_graph_locator_macos)
endif

test('engine-session-boundary', python3,
  args : [
    files('../tools/check-engine-session-boundary.py'),
    meson.project_source_root(),
  ],
  env : python_strict_encoding_env,
)
test('engine-session-boundary-reconcile', python3,
  args : [
    files('../tools/check-engine-session-boundary.py'),
    meson.project_source_root(),
    '--build-root', meson.project_build_root(),
  ],
  env : python_strict_encoding_env,
)
test('engine-session-boundary-self-test', python3,
  args : [
    files('../tools/check-engine-session-boundary.py'),
    '--self-test',
  ],
  env : python_strict_encoding_env,
)

handle_test_object_format = 'elf'
if host_machine.system() == 'windows'
  handle_test_object_format = 'pe'
elif host_machine.system() == 'darwin'
  handle_test_object_format = 'macho'
endif
# libwyrelog follows default_library, so the inspector must be told which kind
# it is actually being handed.  Naming it 'shared' unconditionally selects the
# dynamic-export command, and against a static archive that command reports
# nothing -- which the tool correctly refuses as an unusable inspection rather
# than reading as "no seams present".  Every Windows CI configuration is
# static, so the hardcoded value made this gate fail wherever it mattered most.
handle_test_artifact_kind = 'shared'
if get_option('default_library') == 'static'
  handle_test_artifact_kind = 'archive'
endif
test('handle-test-seams-not-shipped', python3,
  args : [
    files('../tools/check-handle-test-seam-exports.py'),
    'absent',
    handle_test_object_format,
    handle_test_artifact_kind,
    libwyrelog.full_path(),
  ],
  depends : libwyrelog,
  env : python_strict_encoding_env,
)

# Frozen service-credential platform evidence matrix (#382 Unit 6). This is a
# STATIC source/doc/config consistency gate: it asserts the four packaged
# service-credential e2e tests stay inside a `host_machine.system() == 'linux'`
# gate, that docs/service-credential-platform-support.md classifies all three
# platforms in agreement with that gating (Linux=runtime, macOS/Windows=
# build-only) and references the #754-gated #380 portion, and that the CI
# workflows provide each platform's runner + named native gates. Registered
# UNCONDITIONALLY (no platform/build gate) so drift is caught on every runner.
test('service-credential-platform-matrix', python3,
  args : [
    meson.current_source_dir() / 'check-service-credential-platform-matrix.py',
    meson.current_source_dir() / 'meson.build',
    meson.project_source_root() / 'docs' / 'service-credential-platform-support.md',
    meson.project_source_root() / '.github' / 'workflows' / 'ci-main.yml',
    meson.project_source_root() / '.github' / 'workflows' / 'ci-pr.yml',
    meson.current_source_dir()
      / 'test-service-credential-operation-coordinator-execute.c',
    meson.current_source_dir() / 'test-wyctl-basic.c',
  ],
)
test('service-credential-platform-matrix-self-test', python3,
  args : [
    meson.current_source_dir() / 'check-service-credential-platform-matrix.py',
    '--self-test',
  ],
)

if host_machine.system() == 'windows'
  advapi32_dep = meson.get_compiler('c').find_library('Advapi32',
    required : true)
endif
fact_test_support_deps = []
fact_test_support_c_args = []
if host_machine.system() == 'windows'
  fact_test_support_deps += advapi32_dep
  fact_test_support_c_args += '-D_WIN32_WINNT=0x0602'
endif

# Never silently inactive: requesting it where it cannot run is an error.
if get_option('enable_darwin_remount_tests').enabled() and (
    host_machine.system() != 'darwin'
    or not get_option('enable_fact_store').allowed()
    or not get_option('enable_secure_duckdb_bridge').enabled())
  error('enable_darwin_remount_tests requires macOS and '
    + 'enable_secure_duckdb_bridge=enabled')
endif

if get_option('enable_fact_store').allowed() and \
    get_option('enable_secure_duckdb_bridge').enabled()
  # http.c is compiled into this binary with the audit body the build has.
  # WYL_TEST_EXPECT_AUDIT says so independently of WYL_HAS_AUDIT, so that
  # losing the define is a compile error rather than fewer assertions.
  test_offline_backup_source_audit_c_args = []
  test_offline_backup_source_audit_deps = []
  if get_option('enable_audit').allowed()
    test_offline_backup_source_audit_c_args += ['-DWYL_HAS_AUDIT',
      '-DWYL_TEST_EXPECT_AUDIT']
    test_offline_backup_source_audit_deps += service_exchange_private_dep
  endif
  test_offline_backup_source = executable('test-fact-offline-backup-source',
    'test-fact-offline-backup-source.c',
    'fact-test-support.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    c_args : fact_test_support_c_args + [
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
      '-DWYL_HAS_DAEMON_HTTP',
      '-DWYL_TEST_DAEMON_HTTP',
      '-DWYL_HAS_FACT_STORE',
      '-DWYL_HAS_SECURE_DUCKDB_BRIDGE',
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ] + test_offline_backup_source_audit_c_args,
    include_directories : include_directories('../wyrelog'),
    # wirelog_dep: the test includes wyl-engine-private.h, whose wirelog
    # headers are found only by accident when wirelog is system-installed.
    dependencies : [wyrelog_handle_test_seams_dep, wyrelog_client_dep,
      libsoup_dep, daemon_http_private_dep, service_session_private_dep,
      sodium_dep, sqlite_dep, duckdb_dep, wirelog_dep]
      + fact_test_support_deps + test_offline_backup_source_audit_deps,
  )
  # Offline restore runs only on Linux, so elsewhere much of this binary
  # skips.  Under the exit-code protocol a run whose cases all skip, or that
  # matches no case at all, reports Ok: GLib exits 0 for it, and main's
  # wyl_test_normalize_exit_status would turn a 77 into a failure anyway.
  # TAP lets meson see the per-case results and report SKIP.
  #
  # SKIP cannot show a case that was never registered, so
  # fact-offline-backup-source-registrations compares the binary's -l
  # listing with tests/test-fact-offline-backup-source.paths in every
  # non-Windows secure-bridge build (#1391).  Register a new case on
  # every non-Windows host and skip it at runtime, then regenerate the
  # manifest from a Linux build with
  # tools/check-glib-test-list.sh --print <binary>.
  #
  # An -r or -p names whole path components, while an -x is a string
  # prefix.  fact-offline-backup-source-suites fails a suite below that
  # selects no case, and a case that no suite, or two suites, select.
  test('fact-offline-backup-source', test_offline_backup_source,
    depends : wyctl_exe,
    args : ['--tap',
            '-x', '/fact-offline-backup-source/coordinator',
            '-x', '/fact-offline-backup-source/import',
            '-x', '/fact-offline-backup-source/tenant-provisioned-binding',
            '-x', '/fact-offline-backup-source/tenant-bound-abort',
            '-x', '/fact-offline-backup-source/restore-unseal-recovery',
            '-x', '/fact-offline-backup-source/restore-populated-graph-schema-transition',
            '-x', '/fact-offline-backup-source/restore-reserved-graph-abort',
            '-x', '/fact-offline-backup-source/restore-replacement-darwin-evidence-carry',
            '-x', '/fact-offline-backup-source/daemon-macos-commit',
            '-x', '/fact-offline-backup-source/daemon-macos-tenant-commit',
            '-x', '/fact-offline-backup-source/daemon-tenant-v8',
            '-x', '/fact-offline-backup-source/daemon-tenant-force',
            '-x', '/fact-offline-backup-source/daemon-tenant-force-busy-raced',
            '-x', '/fact-offline-backup-source/daemon-tenant-force-graph-restores',
            '-x', '/fact-offline-backup-source/daemon-tenant-force-tenant-restore',
            '-x', '/fact-offline-backup-source/force-recovery',
            '-x', '/fact-offline-backup-source/macos/tenant',
            '-x', '/fact-offline-backup-source/remount',
            # Run apart, by the suites below and fact-offline-restore-graph-
            # rollback.  The trailing slash keeps a sibling such as
            # session-invalid-constructor here: -x matches any path that
            # starts with its argument, -r only whole path components.
            '-x', '/fact-offline-backup-source/rollback/',
            '-x', '/fact-offline-backup-source/session/',
            '-x', '/fact-offline-backup-source/record/',
            '-x', '/fact-offline-backup-source/tenant-replacement-select/',
            '-x', '/fact-offline-backup-source/tenant-commit-v5-dispatch/',
            '-x', '/fact-offline-backup-source/tenant-companion-sync/',
            '-x', '/fact-offline-backup-source/tenant-commit-sync-staged/'],
    protocol : 'tap',
    # DuckDB 2.0 made this binary 1.19 times slower (#1449): 934.0 to 1107.7
    # seconds in the secure-bridge suite at one wyrelog commit on one Linux
    # host.  ubuntu-latest took 718 seconds on 1.5.5, which that factor puts
    # at 855 against the former 900-second deadline.  #1303 U6-12 runs
    # tenant-commit-resume-v5 here on macOS too, about 14 seconds more.
    # #1649 moved its six slowest families into the suites below, and left
    # rollback to fact-offline-restore-graph-rollback, so that the
    # offline-restore-sanitizer job can run all of it under ASan: what is
    # left took 354 seconds alone uninstrumented on one Linux host, where
    # the whole suite took 943, and 1330 under ASan beside the job's other
    # suites.  The timeout stays: macOS runs its macos/commit-* cases here.
    timeout : 1200,
  )
  # The families split out of fact-offline-backup-source (#1649), one -r
  # each: GLib prints a TAP plan per -r, and meson rejects a second plan.
  # On one Linux host, seconds uninstrumented with the seven run together,
  # then under ASan inside the offline-restore-sanitizer suite list:
  # tenant-replacement-select 257 and 655, tenant-commit-v5-dispatch 149
  # and 347, session 68 and 210, record 70 and 195, tenant-companion-sync
  # 76 and 159, tenant-commit-sync-staged 53 and 134.  Each timeout is over
  # twice the uninstrumented time.  macOS is unmeasured.
  test('fact-offline-restore-tenant-replacement-select',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/tenant-replacement-select'],
    protocol : 'tap',
    timeout : 600,
  )
  test('fact-offline-restore-tenant-commit-v5-dispatch',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/tenant-commit-v5-dispatch'],
    protocol : 'tap',
    timeout : 360,
  )
  test('fact-offline-restore-session',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/session'],
    protocol : 'tap',
    timeout : 240,
  )
  test('fact-offline-restore-record',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/record'],
    protocol : 'tap',
    timeout : 240,
  )
  test('fact-offline-restore-tenant-companion-sync',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/tenant-companion-sync'],
    protocol : 'tap',
    timeout : 240,
  )
  test('fact-offline-restore-tenant-commit-sync-staged',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/tenant-commit-sync-staged'],
    protocol : 'tap',
    timeout : 180,
  )
  # The macOS remount cases (#1303), on APFS disk images that
  # tests/darwin-remount-run.sh remounts under a new st_dev, one process per
  # case; registered everywhere, they skip without its hook.  Serial: the
  # wrapper attaches and detaches images.  Last: a serial test makes the
  # runner drain first and then start a dozen of the long restore suites
  # below at once, which slowed them.  25 cases took 192 seconds,
  # calibration included, on one Apple M2 Max; with the 14 tenant commit
  # cases of #1303 C8, 39 took 518 seconds there, and with a journal of two
  # devices decided COMMIT, 40 took 549.  On hosted macos-latest runners,
  # 13 runs of 39 or 40 cases from 2026-12-23 to 2026-12-26 took 422 to 621
  # seconds (#1655), and CI passes --timeout-multiplier 2: about six times
  # the slowest.  On a local host at load averages of 276 to 300, the suite
  # took 1638 and 1681 seconds and once ran out with no failing case; pass
  # --timeout-multiplier on such a host.
  if host_machine.system() == 'darwin' and \
      get_option('enable_darwin_remount_tests').enabled()
    test('fact-offline-restore-darwin-remount', find_program('sh'),
      args : [files('darwin-remount-run.sh'),
              test_offline_backup_source.full_path()],
      depends : test_offline_backup_source,
      is_parallel : false,
      priority : -10,
      timeout : 1800,
    )
  endif
  # The tenant bind to the old provisioning operations.  #1303 U6-12 runs
  # its 19 cases on macOS too: 43 seconds alone on one Apple M2 Max.  Inside
  # the full run they took 107 seconds then and 143 to 153 later, and 173 to
  # over 180 while the remount suite above ran just before them, so the
  # timeout is about twice that.
  test('fact-offline-restore-tenant-old-binding', test_offline_backup_source,
    args : ['--tap',
            '-r', '/fact-offline-backup-source/tenant-provisioned-binding'],
    protocol : 'tap',
    timeout : 360,
  )
  # Abort of a tenant journal bound to its old provisioning operations
  # (#1575).  Each case binds and then aborts a whole two-graph tenant
  # restore, so it runs apart from the binding suite above.  Its six cases,
  # one of them through the daemon, took 20.40 seconds run alone and 24.29
  # seconds within the whole secure-bridge suite on one Linux host.  They
  # run on macOS too since #1303 U6-12: 16.4 seconds alone and 39.7 inside
  # the full run on one Apple M2 Max.
  test('fact-offline-restore-tenant-bound-abort', test_offline_backup_source,
    args : ['--tap',
            '-r', '/fact-offline-backup-source/tenant-bound-abort'],
    protocol : 'tap',
    timeout : 90,
  )
  # The restore unseal is recovery-only (#1303 U5-15a).  Its Linux receipt
  # replay runs a whole graph restore and promotion, and the main run above
  # has no time left for it.  2.55 seconds on the ubuntu-latest CI runner
  # before #1569 added a graph case and eleven tenant cases, each tenant
  # case a whole tenant restore and promotion; with them, 82.30 seconds for
  # thirteen cases there.  #1594 adds a fourteenth, a tenant forced clear,
  # not yet measured there.  The two graph receipt cases and the tenant
  # published-sealed-open case run on macOS too since #1303, the rest
  # skipped there: 6.94 seconds alone on one Apple M2 Max (4.38 for the two
  # graph cases alone, 0.06 before).
  test('fact-offline-restore-unseal-recovery', test_offline_backup_source,
    args : ['--tap',
            '-r', '/fact-offline-backup-source/restore-unseal-recovery'],
    protocol : 'tap',
    timeout : 600,
  )
  # The macOS graph commit through the daemon (#1303 U5-16): seven HTTP
  # end-to-end cases, each a whole graph restore, skipped elsewhere.  The
  # main run above has no time left for them.  24.2 seconds alone and 44.1
  # seconds inside the full run on one Apple M2 Max, and 38.82 seconds on
  # the macos-latest CI runner.
  test('fact-offline-restore-daemon-macos-commit', test_offline_backup_source,
    args : ['--tap',
            '-r', '/fact-offline-backup-source/daemon-macos-commit'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant commit through the daemon (#1303 U6-12): five HTTP
  # end-to-end cases, each a whole two-graph tenant restore driven one
  # resume request per step, skipped elsewhere.  With four cases, 39.5
  # seconds alone and 98.9 inside the full run on one Apple M2 Max; with
  # five, 51.0 alone and 141.0 inside the full run there.  After #1595 added
  # a retry to promotion-v8-refused, 49.8 alone (the retry costs about
  # nothing) and 206.6 inside one full run.
  test('fact-offline-restore-daemon-macos-tenant-commit',
    test_offline_backup_source,
    args : ['--tap',
            '-r', '/fact-offline-backup-source/daemon-macos-tenant-commit'],
    protocol : 'tap',
    timeout : 300,
  )
  # The retried tenant v8 resume through the daemon (#1595), on Linux and
  # macOS: two HTTP cases, each a whole two-graph tenant restore walked one
  # resume request per step to a v8 terminal proof refused once, then retried
  # to the receipt, the second refusing the retry again first.  20.4
  # seconds alone and 69.2 inside the full run on one Apple M2 Max.  Linux
  # is unmeasured here; CI runs it as a named step (ci-pr.yml and
  # ci-main.yml) and the main run above excludes it.
  test('fact-offline-restore-daemon-tenant-v8', test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/daemon-tenant-v8'],
    protocol : 'tap',
    timeout : 300,
  )
  # The forced clear through the daemon (#1594), on Linux and macOS: three
  # HTTP cases, each the same walk to a refused v8 terminal proof, then
  # cleared through POST /facts/restore/force-clear, one of them across a
  # daemon restart and one whose answer fails after the store committed.
  # Inside daemon-tenant-v8 the five cases took 48.8 seconds alone and
  # 205.3 inside the full run on one Apple M2 Max, past 150, so they run
  # here: 33.7 seconds alone and 104.8 inside the full run there.  Linux is
  # unmeasured; CI runs it as a named step (ci-pr.yml and ci-main.yml) and
  # the main run above excludes it.
  test('fact-offline-restore-daemon-tenant-force',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/daemon-tenant-force'],
    protocol : 'tap',
    timeout : 300,
  )
  # The forced clear's BUSY and its raced store answer (#1619), on Linux
  # and macOS: one HTTP case, the same walk to a refused v8 terminal proof,
  # then a force-clear the library answers BUSY and a direct clear whose
  # store call finds the record already forced.  9.5 to 9.7 seconds alone
  # on one Apple M2 Max.  Linux is unmeasured; CI runs it as a named step
  # (ci-pr.yml and ci-main.yml) and the main run above excludes it.
  test('fact-offline-restore-daemon-tenant-force-busy-raced',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/daemon-tenant-force-busy-raced'],
    protocol : 'tap',
    timeout : 300,
  )
  # Graph restores after the forced clear (#1619), on Linux and macOS: one
  # HTTP case, the same walk to a refused v8 terminal proof and a forced
  # clear, then a graph restore of each diverged graph, refused under the
  # ACTIVE tenant and committed once it is sealed.  13.5 to 14.2 seconds
  # alone on one Apple M2 Max (meson's figure for three runs).  Linux is
  # unmeasured; CI runs it as a named step (ci-pr.yml and ci-main.yml) and
  # the main run above excludes it.
  test('fact-offline-restore-daemon-tenant-force-graph-restores',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/daemon-tenant-force-graph-restores'],
    protocol : 'tap',
    timeout : 300,
  )
  # A tenant restore after the forced clear (#1619), on Linux and macOS:
  # one HTTP case, the same walk and forced clear with alpha first moved to
  # DEGRADED, a reconcile of alpha over HTTP and through wyctl, then a
  # tenant restore of both diverged graphs to committed.  19.0 to 20.1
  # seconds alone on one Apple M2 Max (meson's figure for three runs).
  # Linux is unmeasured; CI runs it as a named step (ci-pr.yml and
  # ci-main.yml) and the main run above excludes it.
  test('fact-offline-restore-daemon-tenant-force-tenant-restore',
    test_offline_backup_source,
    depends : wyctl_exe,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/daemon-tenant-force-tenant-restore'],
    protocol : 'tap',
    timeout : 300,
  )
  # Forced graphs left by real causes (#1619): three cases on the daemon
  # fixture, each the same walk to a refused v8 terminal proof and a forced
  # clear, then a leftover a real cause leaves, with the library begin and
  # reconcile answers asserted.  On macOS only, a WAL the library
  # reconcile folds before a graph restore commits and garbage it refuses;
  # on Linux and macOS, a substituted main the begin refuses.  31.0 to 32.2
  # seconds alone on one Apple M2 Max (meson's figure for five runs).
  # Linux is unmeasured; CI runs it as a named step (ci-pr.yml and
  # ci-main.yml) and the main run above excludes it.
  test('fact-offline-restore-force-recovery', test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/force-recovery'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant commit steps (#1303 U6): each case begins, stages and
  # prepares a two-graph tenant restore, which the commit cases also bind
  # and decide, before its own step, and skips elsewhere.  The main run
  # above has no time left for them, and each later U6 unit adds more.
  # 30 cases at #1303 U6-2: 48.3 seconds alone and 95.3 to 98.9 seconds
  # inside the full run on one Apple M2 Max; 29 at #1303 U6-4b, which
  # dropped the interim mode: 45.3 seconds alone and 112.0 inside the full
  # run there, and 79.6 seconds on the macos-latest CI runner.  The
  # excluded macos/tenant/retain, macos/tenant/publish, macos/tenant/v5,
  # macos/tenant/reserve, macos/tenant/companion, macos/tenant/select,
  # macos/tenant/replacements, macos/tenant/v7, macos/tenant/finalize,
  # macos/tenant/selected-cleanup, macos/tenant/promote, macos/tenant/v8,
  # macos/tenant/resume-one, macos/tenant/admit and macos/tenant/bind-all
  # cases show as SKIP here.
  test('fact-offline-restore-macos-tenant', test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/macos/tenant',
            '-x', '/fact-offline-backup-source/macos/tenant/retain',
            '-x', '/fact-offline-backup-source/macos/tenant/publish',
            '-x', '/fact-offline-backup-source/macos/tenant/v5',
            '-x', '/fact-offline-backup-source/macos/tenant/reserve',
            '-x', '/fact-offline-backup-source/macos/tenant/companion',
            '-x', '/fact-offline-backup-source/macos/tenant/select',
            '-x', '/fact-offline-backup-source/macos/tenant/replacements',
            '-x', '/fact-offline-backup-source/macos/tenant/v7',
            '-x', '/fact-offline-backup-source/macos/tenant/finalize',
            '-x', '/fact-offline-backup-source/macos/tenant/selected-cleanup',
            '-x', '/fact-offline-backup-source/macos/tenant/promote',
            '-x', '/fact-offline-backup-source/macos/tenant/v8',
            '-x', '/fact-offline-backup-source/macos/tenant/resume-one',
            '-x', '/fact-offline-backup-source/macos/tenant/admit',
            '-x', '/fact-offline-backup-source/macos/tenant/bind-all'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant RETAIN and rollback-side syncs (#1303 U6-3), one child
  # component of the suite above, which excludes it.  As one suite of 34
  # cases it took 77 to 80 seconds alone on one Apple M2 Max but 282 to 313
  # inside the full run there, contending with the other restore suites,
  # and 82 to 134 seconds in 14 macos-latest CI runs from 2026-12-23 to
  # 2026-12-27, so #1632 split it in two, each in one TAP plan.  RETAIN,
  # 16 cases: 31.8 seconds alone and 108 to 125 inside three full runs on
  # the same machine, so the timeout is about twice the slowest; the
  # macos-latest CI runner has not measured either half yet.
  test('fact-offline-restore-macos-tenant-retain', test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/retain/commit-retain'],
    protocol : 'tap',
    timeout : 300,
  )
  # The rollback-side syncs, SYNC_ROLLBACK and SYNC_RETAIN_DIR, 18 cases:
  # 44.2 seconds alone and 164 to 185 inside the same three full runs, so
  # the timeout is about twice the slowest.  The 16 RETAIN cases show as
  # SKIP here.
  test('fact-offline-restore-macos-tenant-retain-sync',
    test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/macos/tenant/retain',
            '-x',
            '/fact-offline-backup-source/macos/tenant/retain/commit-retain'],
    protocol : 'tap',
    timeout : 400,
  )
  # The macOS tenant PUBLISH and SYNC_PUBLISH_DIR (#1303 U6-4b), one child
  # component of the first suite above, which excludes it, split by step
  # into two suites, one -r prefix and one TAP plan each, since every case
  # first takes eight steps to bring both graphs to PUBLISH.  PUBLISH, 17
  # cases: 50.4 seconds alone on one Apple M2 Max and 126.7 inside the full
  # run there; 88.3 seconds on the macos-latest CI runner.
  test('fact-offline-restore-macos-tenant-publish',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/publish/rename'],
    protocol : 'tap',
    timeout : 300,
  )
  # SYNC_PUBLISH_DIR, 8 cases: 24.3 seconds alone on one Apple M2 Max and
  # 66.9 inside the full run there; 46.4 seconds on the macos-latest CI
  # runner.
  test('fact-offline-restore-macos-tenant-publish-dir',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/publish/dir'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant completion proof (#1303 U6-5), one child component of
  # the first suite above, which excludes it, with one -r prefix and one
  # TAP plan, since every case first takes twelve steps to bring both
  # graphs to PUBLISHED_DURABLE.  7 cases: 23.8 seconds alone and 65.1
  # inside the full run on one Apple M2 Max; 34.3 seconds on the
  # macos-latest CI runner.
  test('fact-offline-restore-macos-tenant-v5-prove',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/v5/prove'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant v5 dispatcher (#1303 U6-5), the other child of
  # macos/tenant/v5, in its own suite since a case drives up to twelve
  # steps from the decision.  9 cases: 29.8 seconds alone and 91.3 inside
  # the full run on one Apple M2 Max; 45.5 seconds on the macos-latest CI
  # runner.
  test('fact-offline-restore-macos-tenant-v5-dispatch',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/v5/dispatch'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant replacement reservation (#1303 U6-7), one child
  # component of the first suite above, which excludes it, with one -r
  # prefix and one TAP plan, since every case first takes twelve steps to
  # bring both graphs to PUBLISHED_DURABLE.  11 cases: 35.7 seconds alone
  # and 107.7 inside the full run on one Apple M2 Max; the macos-latest CI
  # runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-reserve',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/reserve'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant companion step (#1303 U6-8), one child component of
  # the first suite above, which excludes it, with one -r prefix and one
  # TAP plan, since every case first takes twelve steps to bring both
  # graphs to PUBLISHED_DURABLE and then reserves.  19 cases, split by
  # path into companion/step and companion/refuse should the suite need
  # two: 61.1 seconds alone and 166.2 inside the full run on one Apple M2
  # Max; the macos-latest CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-companion',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/companion'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant selection (#1303 U6-9), one child component of the
  # first suite above, which excludes it, split by path into three suites,
  # one -r prefix and one TAP plan each, since every case first takes
  # twelve steps to bring both graphs to PUBLISHED_DURABLE, then reserves
  # and syncs both companions.  select/step, 5 cases: 19.3 seconds alone
  # and 56.2 inside the full run on one Apple M2 Max; the macos-latest
  # CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-select',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/select/step'],
    protocol : 'tap',
    timeout : 300,
  )
  # select/evidence, 8 cases: 27.2 seconds alone and 86.7 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-select-evidence',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/select/evidence'],
    protocol : 'tap',
    timeout : 300,
  )
  # select/namespace, 6 cases: 20.8 seconds alone and 65.5 inside
  # the full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-select-namespace',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/select/namespace'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant replacements dispatcher (#1303 U6-9), one child
  # component of the first suite above, which excludes it, with one -r
  # prefix and one TAP plan.  It has its own suite for its cost: every case
  # first takes twelve steps to bring both graphs to PUBLISHED_DURABLE.
  # 5 cases: 19.3 seconds alone and 59.3 inside the full run on one Apple
  # M2 Max; the macos-latest CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-replacements',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/replacements'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant v7 proof (#1303 U6-10), one child component of the
  # first suite above, which excludes it, with one -r prefix and one TAP
  # plan.  It has its own suite for its cost: every case first takes twelve
  # steps to bring both graphs to PUBLISHED_DURABLE, then reserves, syncs
  # both companions and selects.  11 cases: 36.3 seconds alone and
  # 105.5 inside the full run on one Apple M2 Max; the macos-latest CI
  # runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-v7',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/v7'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant FINALIZE (#1303 U6-10), one child component of the
  # first suite above, which excludes it, split by path into four suites,
  # one -r prefix and one TAP plan each, since every case first takes
  # twelve steps to bring both graphs to PUBLISHED_DURABLE, then reserves,
  # syncs both companions and selects, and most cases finalize once or
  # twice.  finalize/step, 4 cases: 13.0 seconds alone and 57.8 inside
  # the full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-finalize',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/finalize/step'],
    protocol : 'tap',
    timeout : 300,
  )
  # finalize/recovery, 5 cases: 19.4 seconds alone and 68.2 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-finalize-recovery',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/finalize/recovery'],
    protocol : 'tap',
    timeout : 300,
  )
  # finalize/evidence, 7 cases: 26.0 seconds alone and 88.8 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-finalize-evidence',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/finalize/evidence'],
    protocol : 'tap',
    timeout : 300,
  )
  # finalize/namespace, 6 cases: 19.7 seconds alone and 70.8 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-finalize-namespace',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/finalize/namespace'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant selected-cleanup dispatcher (#1303 U6-10), one child
  # component of the first suite above, which excludes it: each case
  # brings both graphs to v7 as the FINALIZE cases do, and then finalizes
  # and promotes both through the dispatcher (#1303 U6-11).  6 cases:
  # 20.4 seconds alone and 52.7 inside the full run on one Apple M2 Max;
  # the macos-latest CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-selected-cleanup',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/selected-cleanup'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant promotion (#1303 U6-11), one child component of the
  # first suite above, which excludes it, split by path into three suites:
  # each case brings both graphs to v7 and finalizes both, as the FINALIZE
  # cases do, before it promotes.  promote/step, 4 cases: 13.3 seconds
  # alone and 35.0 inside the full run on one Apple M2 Max; the
  # macos-latest CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-promote',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/promote/step'],
    protocol : 'tap',
    timeout : 300,
  )
  # promote/evidence, 6 cases: 20.2 seconds alone and 46.0 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-promote-evidence',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/promote/evidence'],
    protocol : 'tap',
    timeout : 300,
  )
  # promote/namespace, 5 cases: 16.6 seconds alone and 36.9 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-promote-namespace',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/promote/namespace'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant v8 terminal proof (#1303 U6-11), one child component
  # of the first suite above, which excludes it, split by path into two
  # suites: each case brings both graphs to v7, finalizes and promotes
  # both before it proves the restore terminal.  v8/step, 6 cases:
  # 21.7 seconds alone and 82.8 inside the full run on one Apple
  # M2 Max; the macos-latest CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-v8',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/v8/step'],
    protocol : 'tap',
    timeout : 300,
  )
  # v8/recovery, 5 cases: 17.2 seconds alone and 66.3 inside the
  # full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.  With the eight forced-clear cases (#1594), 13 cases:
  # 46.1 seconds alone there and 127.4 inside the full run.
  test('fact-offline-restore-macos-tenant-v8-recovery',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/v8/recovery'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant resume_one (#1303 U6-12), one child component of the
  # first suite above, which excludes it: each case decides a two-graph
  # tenant restore and resumes it one step per call, two of them to
  # terminal.  9 cases: 24.0 seconds alone and 54.0 inside
  # the full run on one Apple M2 Max; the macos-latest CI runner has not
  # measured it yet.
  test('fact-offline-restore-macos-tenant-resume-one',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/resume-one'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant commit admission (#1303 U6-12), one child component of
  # the first suite above, which excludes it: each case binds a two-graph
  # tenant restore graph by graph and admits it, replaying both graphs.
  # 15 cases: 26.9 seconds alone and 74.0 inside the full run on one
  # Apple M2 Max; the macos-latest CI runner has not measured it yet.
  test('fact-offline-restore-macos-tenant-admit',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/admit'],
    protocol : 'tap',
    timeout : 300,
  )
  # The macOS tenant bind-all (#1303 U6-12), one child component of the
  # first suite above, which excludes it: each case prepares a two-graph
  # tenant restore and binds it, every bind proving both graphs by
  # evidence.  Its 12 cases: 18.8 seconds alone and 46.3 inside the full
  # run on one Apple M2 Max.
  test('fact-offline-restore-macos-tenant-bind-all',
    test_offline_backup_source,
    args : ['--tap', '-r',
            '/fact-offline-backup-source/macos/tenant/bind-all'],
    protocol : 'tap',
    timeout : 300,
  )
  test('fact-offline-restore-graph-coordinator', test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/coordinator'],
    protocol : 'tap',
    timeout : 120,
  )
  test('fact-offline-restore-graph-import', test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/import'],
    protocol : 'tap',
    timeout : 240,
  )
  # 112.0 seconds on the macos-latest CI runner and 85.9 seconds on
  # ubuntu-latest before #1303 U6-2; 67.6 seconds alone on one Apple M2 Max,
  # but over 120 seconds inside the full run there once the macOS tenant
  # suite above runs beside it.  At #1303 U6-4b: 108.0 seconds on
  # macos-latest and 77.8 seconds on ubuntu-latest.
  test('fact-offline-restore-graph-rollback', test_offline_backup_source,
    args : ['--tap', '-r', '/fact-offline-backup-source/rollback'],
    protocol : 'tap',
    timeout : 300,
  )
  # A whole graph restore across a populated schema transition, and its
  # reserved-replacement abort, on Linux and, since #1303, on macOS.  The
  # main run above has no time left for whole restores.  One -p each: GLib
  # prints a TAP plan after every -p path, and meson rejects a second plan.
  # Each took 3.5 to 4.8 seconds alone and 6.0 seconds run as a pair on
  # one Apple M2 Max; the timeout leaves room for a loaded runner.
  test('fact-offline-restore-graph-schema-transition',
    test_offline_backup_source,
    args : ['--tap', '-p',
            '/fact-offline-backup-source/restore-populated-graph-schema-transition'],
    protocol : 'tap',
    timeout : 120,
  )
  test('fact-offline-restore-graph-reserved-abort', test_offline_backup_source,
    args : ['--tap', '-p',
            '/fact-offline-backup-source/restore-reserved-graph-abort'],
    protocol : 'tap',
    timeout : 120,
  )
  # One Darwin evidence value carried through a graph restore's selection,
  # FINALIZE and promotion: on Linux, synthetic bytes through the Linux
  # drivers; since #1303, on macOS, real evidence through the macOS steps,
  # with a forged carry refused between them.  A whole restore, so out of
  # the main run.  1.8 to 2.5 seconds alone on one Apple M2 Max; not yet
  # measured on Linux.  The timeout leaves room for a loaded runner.
  test('fact-offline-restore-replacement-evidence-carry',
    test_offline_backup_source,
    args : ['--tap', '-p',
            '/fact-offline-backup-source/restore-replacement-darwin-evidence-carry'],
    protocol : 'tap',
    timeout : 120,
  )
  # The Windows secure-bridge row names its suites explicitly and cannot run
  # the whole binary (its POSIX cases have never run there), so the Windows
  # reconstitution and backup-source cases get an invocation of their own.
  # One -r prefix, not one -p per case: GLib (2.88 on the row) prints a
  # late TAP plan after every -p path, and meson's TAP parser reports a
  # second plan as an ERROR even when every case passed.
  # Runs 40185256787 and 40189091510 took 179.36 s and 179.99 s for all
  # 29 cases; 40194419110 hit 180.46 s after 27 cases. Give this Windows
  # aggregate a bounded 360 s budget, about twice the completed runtime.
  if host_machine.system() == 'windows'
    test('fact-offline-restore-windows-reconstitution',
      test_offline_backup_source,
      args : ['--tap', '-r', '/fact-offline-backup-source/windows'],
      protocol : 'tap',
      timeout : 360,
    )
  endif
  if host_machine.system() != 'windows'
    test('fact-offline-backup-source-registrations', find_program('sh'),
      args : [files('../tools/check-glib-test-list.sh'),
              test_offline_backup_source.full_path(),
              files('test-fact-offline-backup-source.paths')],
      depends : test_offline_backup_source,
      timeout : 30,
    )
    # Every meson test that runs this binary must select at least one
    # case, and together they must select each case of the manifest
    # exactly once (#1670).  Only darwin-remount-run.sh runs the remount
    # cases, and it lists them itself, so they are left unselected here.
    test('fact-offline-backup-source-suites', python3,
      args : [glib_test_suites_checker,
              meson.project_build_root() / 'meson-info' / 'intro-tests.json',
              test_offline_backup_source.full_path(),
              files('test-fact-offline-backup-source.paths'),
              '--unselected', '/fact-offline-backup-source/remount'],
      depends : test_offline_backup_source,
      env : python_strict_encoding_env,
      timeout : 60,
    )
  endif
  # Only macOS skips these cases.  Every case of a skip row of
  # docs/fact-offline-restore-macos-coverage.md is selected without its
  # children and must skip with its row's message (#1656): 160 cases, in
  # one run of well under a second.
  if host_machine.system() == 'darwin'
    test('fact-offline-backup-source-macos-skips', python3,
      args : [macos_skip_coverage_checker,
              files('../docs/fact-offline-restore-macos-coverage.md'),
              files('test-fact-offline-backup-source.c'),
              files('meson.build'),
              test_offline_backup_source.full_path()],
      depends : test_offline_backup_source,
      env : python_strict_encoding_env,
      timeout : 60,
    )
  endif
endif

if get_option('enable_fact_store').allowed()
  test_offline_backup_bundle = executable('test-fact-offline-backup-bundle',
    'test-fact-offline-backup-bundle.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : [include_directories('..'),
      include_directories('../wyrelog')],
    dependencies : [wyrelog_handle_test_seams_dep] + fact_test_support_deps,
  )
  test('fact-offline-backup-bundle', test_offline_backup_bundle)
endif

test_offline_restore_journal_stage = executable(
  'test-fact-offline-restore-journal-stage',
  'test-fact-offline-restore-journal-stage.c',
  'fact-test-support.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_handle_test_seams_dep, sqlite_dep]
    + fact_test_support_deps,
)
test('fact-offline-restore-journal-stage', test_offline_restore_journal_stage,
  timeout : 120,
)

test_smoke = executable('test-smoke',
  'test-smoke.c',
  dependencies : [wyrelog_dep],
)

test('smoke', test_smoke)

test_boot_smoke = executable('test-boot-smoke',
  'test-boot-smoke.c',
  dependencies : [wyrelog_dep],
)

test('boot-smoke', test_boot_smoke)

test('wyrelogd-check', wyrelogd_exe,
  args : [
    '--template-dir',
    meson.project_source_root() / 'templates' / 'access',
    '--check',
  ],
)

if host_machine.system() != 'windows'
  sh = find_program('sh')
  # The registration guard below must itself fail closed, so its
  # self-test runs wherever sh does, secure bridge or not.
  test('check-glib-test-list-self-test', sh,
    args : [files('../tools/test-check-glib-test-list.sh'),
            files('../tools/check-glib-test-list.sh')],
    timeout : 30,
  )
  test('wyrelogd-production-gates', sh,
    args : [
      meson.current_source_dir() / 'check-wyrelogd-production-gates.sh',
      wyrelogd_exe.full_path(),
      meson.project_source_root() / 'templates' / 'access',
      python3.full_path(),
    ],
    depends : wyrelogd_exe,
  )

  test('wyrelogd-profiles', sh,
    args : [
      meson.current_source_dir() / 'check-wyrelogd-profiles.sh',
      wyrelogd_exe.full_path(),
      meson.project_source_root() / 'templates' / 'access',
      python3.full_path(),
    ],
    depends : wyrelogd_exe,
    timeout : 60,
  )

  # Subprocess-level coverage for the --config TOCTOU gate and the
  # --profile-info bootstrap-key staleness probe. The in-process unit
  # tests (test-daemon-options) reach the helpers via reference
  # implementations; this test drives the daemon binary end-to-end so
  # the real open(2)/fstat(2)/sqlite3 paths are exercised.
  test('wyrelogd-conf-gate', sh,
    args : [
      meson.current_source_dir() / 'check-wyrelogd-conf-gate.sh',
      wyrelogd_exe.full_path(),
      meson.project_source_root() / 'templates' / 'access',
      python3.full_path(),
    ],
    depends : wyrelogd_exe,
    timeout : 60,
  )

  wyrelogd_sigterm_cmd = '"' + wyrelogd_exe.full_path()
  wyrelogd_sigterm_cmd += '" --template-dir "'
  wyrelogd_sigterm_cmd += meson.project_source_root() / 'templates' / 'access'
  wyrelogd_sigterm_cmd += '"'
  if build_client
    wyrelogd_sigterm_cmd += ' --listen-port 0'
  endif
  wyrelogd_sigterm_cmd += ' & pid=$!; sleep 1; kill -TERM "$pid"; wait "$pid"'
  test('wyrelogd-sigterm', sh,
    args : [
      '-c',
      wyrelogd_sigterm_cmd,
    ],
    depends : wyrelogd_exe,
  )

  if build_client
    wyrelogd_healthz_expect_audit = '0'
    if get_option('enable_audit').allowed()
      wyrelogd_healthz_expect_audit = '1'
    endif
    test('wyrelogd-healthz', sh,
      args : [
        meson.current_source_dir() / 'check-wyrelogd-healthz.sh',
        wyrelogd_exe.full_path(),
        meson.project_source_root() / 'templates' / 'access',
        python3.full_path(),
        wyrelogd_healthz_expect_audit,
      ],
      depends : wyrelogd_exe,
    )
    test('daemon-http-body-limits', python3,
      args : [
        meson.current_source_dir() / 'test-daemon-http-body-limits.py',
        wyrelogd_exe.full_path(),
        meson.project_source_root() / 'templates' / 'access',
        wyrelogd_healthz_expect_audit,
      ],
      depends : wyrelogd_exe,
      timeout : 60,
    )
    test('wyrelogd-startup-readiness', sh,
      args : [
        meson.current_source_dir() / 'check-wyrelogd-startup-readiness.sh',
        wyrelogd_exe.full_path(),
        meson.project_source_root() / 'templates' / 'access',
        python3.full_path(),
      ],
      depends : wyrelogd_exe,
      env : python_strict_encoding_env,
    )
    if get_option('enable_audit').allowed()
      test('wyrelogd-bootstrap-admin', sh,
        args : [
          meson.current_source_dir() / 'check-wyrelogd-bootstrap-admin.sh',
          wyrelogd_exe.full_path(),
          wyctl_exe.full_path(),
          meson.project_source_root() / 'templates' / 'access',
          python3.full_path(),
        ],
        depends : [wyrelogd_exe, wyctl_exe],
        env : python_strict_encoding_env,
        timeout : 180,
      )
    endif
  endif
endif

test_client_smoke = executable('test-client-smoke',
  'test-client-smoke.c',
  dependencies : [wyrelog_client_dep, libsoup_dep],
)

test('client-smoke', test_client_smoke)

if build_client
  test('client-exports', python3,
    args : [
      meson.project_source_root() / 'tools' / 'check-client-exports.py',
      libwyrelog_client.full_path(),
    ],
  )
endif

if build_client
  test_daemon_http_decide_uses_shared_wyrelog = (
    get_option('default_library') == 'shared'
  )
  if get_option('default_library') == 'both'
    # Meson 1.1-1.5 always selects the shared library from a both_library().
    # Since 1.6, only an explicit static selection changes that default; auto
    # and shared continue to select the shared library.
    test_daemon_http_decide_uses_shared_wyrelog = true
    if meson.version().version_compare('>=1.6.0')
      test_daemon_http_decide_uses_shared_wyrelog = (
        get_option('default_both_libraries') != 'static'
      )
    endif
  endif
  test_daemon_http_decide_c_args = [
    '-DWYL_HAS_DAEMON_HTTP',
    # The data-credential log check needs the library's INFO records; tell
    # the test whether the library compiled them in.
    '-DWYL_LOG_MAX_LEVEL=' + wyrelog_log_max.to_string(),
    '-DWYL_TEST_DAEMON_HTTP',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    # The four daemon-http-decide variants share one source file with one
    # main() per variant; helpers irrelevant to the active variant remain
    # defined to keep the source readable.
    '-Wno-unused-function',
  ] + fact_test_support_c_args
  test_daemon_http_decide_deps = [
    wyrelog_dep,
    wirelog_dep,
    wyrelog_client_dep,
    libsoup_dep,
    sqlite_dep,
    sodium_dep,
    service_session_private_dep,
  ] + fact_test_support_deps
  if get_option('enable_fact_store').allowed()
    test_daemon_http_decide_c_args += '-DWYL_HAS_FACT_STORE'
    test_daemon_http_decide_deps += duckdb_dep
    if (host_machine.system() == 'windows' or
        not test_daemon_http_decide_uses_shared_wyrelog)
      # Windows and static selections keep the existing in-executable test
      # friend.  A shared POSIX selection uses the isolated seed helper DSO.
      test_daemon_http_decide_c_args += [
        '-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS',
      ]
    else
      test_daemon_http_decide_c_args += [
        '-DWYL_TEST_DAEMON_HTTP_SEED_HELPER_DSO',
      ]
    endif
  endif
  test_daemon_http_decide_audit_enabled = get_option('enable_audit').allowed()
  test_daemon_http_decide_audit_mode = (
    test_daemon_http_decide_audit_enabled ? 'enabled' : 'disabled'
  )
  if test_daemon_http_decide_audit_enabled
    test_daemon_http_decide_c_args += '-DWYL_HAS_AUDIT'
    test_daemon_http_decide_deps += duckdb_dep
    test_daemon_http_decide_deps += service_exchange_private_dep
  endif
  test_daemon_http_decide_deps += daemon_http_private_dep
  test_daemon_http_decide_link_with = []
  test_daemon_http_decide_targets = []
  if (host_machine.system() != 'windows' and
      get_option('enable_fact_store').allowed() and
      test_daemon_http_decide_uses_shared_wyrelog)
    test_daemon_http_decide_seed_wyrelog = libwyrelog
    if get_option('default_library') == 'both'
      test_daemon_http_decide_seed_wyrelog = libwyrelog.get_shared_lib()
    endif
    test_daemon_http_decide_seed_helper = shared_library(
      'test-daemon-http-decide-seed-helper',
      'test-daemon-http-decide-seed-helper.c',
      '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
      '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
      '../wyrelog/auth/service-credential-operation-storage-private.c',
      include_directories : [wyrelog_inc, include_directories('../wyrelog')],
      dependencies : wyrelog_deps,
      link_with : test_daemon_http_decide_seed_wyrelog,
      c_args : wyrelog_c_args + [
        '-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS',
      ],
      gnu_symbol_visibility : 'hidden',
      build_by_default : false,
      install : false,
    )
    test_daemon_http_decide_link_with += [
      test_daemon_http_decide_seed_helper,
    ]
  endif
  test_daemon_http_decide = executable('test-daemon-http-decide',
    'test-daemon-http-decide.c',
    'fact-test-support.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    '../wyrelog/daemon/service-credential-handoff-private.c',
    c_args : test_daemon_http_decide_c_args,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_daemon_http_decide_deps,
    link_with : test_daemon_http_decide_link_with,
  )
  test_daemon_http_decide_targets += [test_daemon_http_decide]

  # The policy-write sanitizer job runs this default variant under ASan+UBSan
  # and then five more times in parallel.  With the lifecycle revocation
  # tests of #1476 it measured 175s, 175s and 178s on an 88-core host
  # (135s, 144s and 144s before them): 74% of a 240s budget before CI's
  # slower runners and the parallel repeat, which took the audit and service
  # variants past 240.  It takes their 600s rather than trimming coverage,
  # and test-daemon-http-decide-private-companion-boundary.py pins it.
  test('daemon-http-decide', test_daemon_http_decide, timeout : 600)

  test_daemon_http_decide_refresh = executable('test-daemon-http-decide-refresh',
    'test-daemon-http-decide.c',
    'fact-test-support.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    '../wyrelog/daemon/service-credential-handoff-private.c',
    c_args : test_daemon_http_decide_c_args + '-DWYL_TEST_VARIANT_REFRESH',
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_daemon_http_decide_deps,
    link_with : test_daemon_http_decide_link_with,
  )
  test_daemon_http_decide_targets += [test_daemon_http_decide_refresh]

  test('daemon-http-decide-refresh', test_daemon_http_decide_refresh,
    timeout : 960,
  )

  test_daemon_http_decide_service = executable('test-daemon-http-decide-service',
    'test-daemon-http-decide.c',
    'fact-test-support.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    '../wyrelog/daemon/service-credential-handoff-private.c',
    c_args : test_daemon_http_decide_c_args + '-DWYL_TEST_VARIANT_SERVICE',
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_daemon_http_decide_deps,
    link_with : test_daemon_http_decide_link_with,
  )
  test_daemon_http_decide_targets += [test_daemon_http_decide_service]

  # Same story as the audit variant below.  Under the policy-write sanitizer
  # job this target measured 149s, 197s, 205s, 212s, 213s, 214s and 215s
  # across consecutive runs as coverage grew, then hit TIMEOUT at 240s on
  # PR #1352, whose diff does not reach the daemon.  The deadline moves to
  # the audit variant's 600s rather than trimming coverage, and
  # test-daemon-http-decide-private-companion-boundary.py pins it.
  test('daemon-http-decide-service', test_daemon_http_decide_service,
    timeout : 600,
  )

  # The audit variant's 600s deadline below was 240, set against a plain
  # build.  The policy-write sanitizer job runs it under ASan+UBSan and then
  # five more times in parallel, where it measured 177.66s, then 189.52s,
  # then 207.68s as coverage grew, and 194s / 217s / TIMEOUT on the repeat
  # pass of those same three runs.  217 against 240 is 90% of budget, a
  # margin rather than a pass, and it crossed the first time the runner was
  # slower.  The work is legitimate, so the deadline moved rather than the
  # coverage.  Moving it again means editing
  # test-daemon-http-decide-private-companion-boundary.py, which pins the
  # value -- that is the point of the pin, not an obstacle to it.
  if test_daemon_http_decide_audit_enabled
    test_daemon_http_decide_audit = executable('test-daemon-http-decide-audit',
      'test-daemon-http-decide.c',
      'fact-test-support.c',
      '../wyrelog/daemon/auth-registry-private.c',
      '../wyrelog/daemon/http.c',
      '../wyrelog/daemon/delta.c',
      '../wyrelog/daemon/fact-status.c',
      '../wyrelog/daemon/service-credential-handoff-private.c',
      c_args : test_daemon_http_decide_c_args + '-DWYL_TEST_VARIANT_AUDIT',
      include_directories : [wyrelog_inc, include_directories('../wyrelog')],
      dependencies : test_daemon_http_decide_deps,
      link_with : test_daemon_http_decide_link_with,
    )
    test_daemon_http_decide_targets += [test_daemon_http_decide_audit]

    test('daemon-http-decide-audit', test_daemon_http_decide_audit,
      timeout : 600,
    )
  endif

  test('daemon-http-decide-private-companion-boundary', python3,
    args : [
      meson.current_source_dir() / 'test-daemon-http-decide-private-companion-boundary.py',
      meson.current_source_dir() / 'meson.build',
      meson.current_source_dir() / 'test-daemon-http-decide-seed-helper.c',
      meson.current_source_dir() / 'test-daemon-http-decide-seed-helper.h',
      meson.current_source_dir() / 'test-daemon-http-decide.c',
      meson.project_source_root() / '.github' / 'workflows' / 'ci-pr.yml',
      meson.project_source_root() / '.github' / 'workflows' / 'ci-main.yml',
    ],
  )

  if host_machine.system() != 'windows'
    check_daemon_http_decide_private_symbols = find_program(
      '../tools/check-daemon-http-decide-private-symbols.py',
    )
    test('daemon-http-decide-private-symbols-self-test',
      check_daemon_http_decide_private_symbols,
      args : ['--self-test'],
    )
    if (get_option('enable_fact_store').allowed() and
        test_daemon_http_decide_uses_shared_wyrelog)
      test_daemon_http_decide_target_paths = []
      foreach target : test_daemon_http_decide_targets
        test_daemon_http_decide_target_paths += [target.full_path()]
      endforeach
      test('daemon-http-decide-private-symbols',
        check_daemon_http_decide_private_symbols,
        args : [
          '--audit-mode',
          test_daemon_http_decide_audit_mode,
          meson.project_build_root() / 'meson-info' / 'intro-installed.json',
          test_daemon_http_decide_seed_helper.full_path(),
          meson.current_source_dir() / 'test-daemon-http-decide-seed-helper.h',
          libwyrelog.full_path(),
        ] + test_daemon_http_decide_target_paths,
        depends : [
          test_daemon_http_decide_seed_helper,
          libwyrelog,
        ] + test_daemon_http_decide_targets,
      )
    endif
  endif

  test_daemon_http_guards = executable('test-daemon-http-guards',
    'test-daemon-http-guards.c',
    dependencies : [wyrelog_dep, libsoup_dep, daemon_http_private_dep],
  )
  test('daemon-http-guards', test_daemon_http_guards)

  test_daemon_http_body_limit = executable('test-daemon-http-body-limit',
    'test-daemon-http-body-limit.c',
    dependencies : [wyrelog_dep, libsoup_dep, daemon_http_private_dep],
  )
  test('daemon-http-body-limit-writes', test_daemon_http_body_limit)

  test('daemon-http-guards-structure', python3,
    args : [
      meson.current_source_dir() / 'test-daemon-http-guards-structure.py',
      meson.project_source_root() / 'wyrelog' / 'daemon' / 'http.c',
    ],
  )

  test('session-state-atomic-accessor-structure', python3,
    args : [
      meson.current_source_dir()
        / 'test-session-state-atomic-accessor-structure.py',
      meson.project_source_root(),
    ],
  )

  check_daemon_http_route_registrations = find_program(
    '../tools/check-daemon-http-route-registrations.py',
  )
  daemon_http_route_guard_cc = meson.get_compiler('c').cmd_array()
  test('daemon-http-route-registrations-self-test',
    check_daemon_http_route_registrations,
    args : [
      '--self-test',
      '--compiler-id', meson.get_compiler('c').get_id(),
      '--',
    ] + daemon_http_route_guard_cc,
    timeout : 180,
  )
  test('daemon-http-route-registrations',
    check_daemon_http_route_registrations,
    args : [
      meson.project_source_root(),
      '--build-root', meson.project_build_root(),
      '--compiler-id', meson.get_compiler('c').get_id(),
    ],
    timeout : 180,
  )

  test_daemon_http_mfa_c_args = [
    '-DWYL_HAS_DAEMON_HTTP',
    '-DWYL_TEST_DAEMON_HTTP',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ]
  test_daemon_http_mfa_deps = [
    wyrelog_dep,
    wyrelog_client_dep,
    libsoup_dep,
    sodium_dep,
    sqlite_dep,
    service_session_private_dep,
  ]
  if get_option('enable_fact_store').allowed()
    test_daemon_http_mfa_c_args += '-DWYL_HAS_FACT_STORE'
    test_daemon_http_mfa_deps += duckdb_dep
  endif
  if get_option('enable_audit').allowed()
    test_daemon_http_mfa_c_args += '-DWYL_HAS_AUDIT'
    test_daemon_http_mfa_deps += duckdb_dep
    test_daemon_http_mfa_deps += service_exchange_private_dep
  endif
  test_daemon_http_mfa_deps += daemon_http_private_dep
  test_daemon_http_mfa = executable('test-daemon-http-mfa',
    'test-daemon-http-mfa.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    '../wyrelog/daemon/service-credential-handoff-private.c',
    c_args : test_daemon_http_mfa_c_args,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_daemon_http_mfa_deps,
  )

  test('daemon-http-mfa', test_daemon_http_mfa, timeout : 60)

  test_daemon_http_profile_events_c_args = [
    '-DWYL_HAS_DAEMON_HTTP',
    '-DWYL_TEST_DAEMON_HTTP',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ]
  test_daemon_http_profile_events_deps = [
    wyrelog_dep,
    wyrelog_client_dep,
    libsoup_dep,
    sodium_dep,
    sqlite_dep,
    service_session_private_dep,
  ]
  if get_option('enable_fact_store').allowed()
    test_daemon_http_profile_events_c_args += '-DWYL_HAS_FACT_STORE'
    test_daemon_http_profile_events_deps += duckdb_dep
  endif
  if get_option('enable_audit').allowed()
    test_daemon_http_profile_events_c_args += '-DWYL_HAS_AUDIT'
    test_daemon_http_profile_events_deps += duckdb_dep
    test_daemon_http_profile_events_deps += service_exchange_private_dep
  endif
  test_daemon_http_profile_events_deps += daemon_http_private_dep
  test_daemon_http_profile_events = executable('test-daemon-http-profile-events',
    'test-daemon-http-profile-events.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    '../wyrelog/daemon/service-credential-handoff-private.c',
    c_args : test_daemon_http_profile_events_c_args,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_daemon_http_profile_events_deps,
  )

  test('daemon-http-profile-events', test_daemon_http_profile_events,
    timeout : 60)

  if get_option('enable_fact_store').allowed()
    test_daemon_http_facts_c_args = [
      '-DWYL_HAS_DAEMON_HTTP',
      '-DWYL_TEST_DAEMON_HTTP',
      '-DWYL_HAS_FACT_STORE',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ]
    test_daemon_http_facts_c_args += fact_test_support_c_args
    test_daemon_http_facts_deps = [
      wyrelog_handle_test_seams_dep,
      wirelog_dep,
      wyrelog_client_dep,
      libsoup_dep,
      sodium_dep,
      duckdb_dep,
      sqlite_dep,
      service_session_private_dep,
    ]
    test_daemon_http_facts_deps += fact_test_support_deps
    if get_option('enable_audit').allowed()
      test_daemon_http_facts_c_args += '-DWYL_HAS_AUDIT'
      test_daemon_http_facts_deps += duckdb_dep
      test_daemon_http_facts_deps += service_exchange_private_dep
    endif
    if get_option('enable_secure_duckdb_bridge').enabled()
      test_daemon_http_facts_c_args += '-DWYL_HAS_SECURE_DUCKDB_BRIDGE'
    endif
    test_daemon_http_facts_deps += daemon_http_private_dep
    test_daemon_http_facts = executable('test-daemon-http-facts',
      'test-daemon-http-facts.c',
      'fact-test-support.c',
      '../wyrelog/daemon/auth-registry-private.c',
      '../wyrelog/daemon/http.c',
      '../wyrelog/daemon/delta.c',
      '../wyrelog/daemon/fact-status.c',
      c_args : test_daemon_http_facts_c_args,
      include_directories : [wyrelog_inc, include_directories('../wyrelog')],
      dependencies : test_daemon_http_facts_deps,
    )

    # Keep production-linked credential tests intact; this additional target
    # observes actual fact-engine entry and ambiguous-commit credential repair
    # through the existing test-only archive.
    if get_option('enable_audit').allowed()
      test_recursive_credentials = executable('test-daemon-http-recursive-credentials',
        'test-daemon-http-decide.c',
        'fact-test-support.c',
        '../wyrelog/daemon/auth-registry-private.c',
        '../wyrelog/daemon/http.c',
        '../wyrelog/daemon/delta.c',
        '../wyrelog/daemon/fact-status.c',
        '../wyrelog/daemon/service-credential-handoff-private.c',
        '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
        '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
        '../wyrelog/auth/service-credential-operation-storage-private.c',
        c_args : test_daemon_http_facts_c_args + [
          '-DWYL_TEST_RECURSIVE_CREDENTIALS',
          '-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS',
          '-Wno-unused-function',
        ],
        include_directories : [wyrelog_inc, include_directories('../wyrelog')],
        dependencies : test_daemon_http_facts_deps,
      )
      test('daemon-http-recursive-credentials', test_recursive_credentials,
        timeout : 120)
    endif

    test_daemon_http_facts_env = environment()
    if host_machine.system() == 'windows'
      test_daemon_http_facts_env.set(
        'G_MESSAGES_DEBUG',
        'wyrelog-fact-http-store wyrelog-fact-resolver',
      )
    endif
    # The Windows clang-cl full suite measured this case at 61.15 seconds
    # (CI run 35311765477) with every assertion passing, and later between
    # 44.01 and 91.12 seconds with the test unchanged (runs 38666073545,
    # 38570747241, 38566692465, 38676358194 and 38681889499; issue #1413),
    # where 91.12 seconds was a TIMEOUT against the 90-second limit.
    # DuckDB 2.0 then made every database open and query slower (#1449): at
    # one wyrelog commit on one Linux host this case went from 41.6 to 67.9
    # seconds with the source-built DuckDB and from 32.7 to 46.1 with the
    # prebuilt one.  Scale both deadlines by that measured factor instead of
    # treating the upstream slowdown as a functional failure.
    test_daemon_http_facts_timeout = 120
    if host_machine.system() == 'windows'
      test_daemon_http_facts_timeout = 240
    endif
    test('daemon-http-facts', test_daemon_http_facts,
      env : test_daemon_http_facts_env,
      timeout : test_daemon_http_facts_timeout,
    )
    # The empty-schema checks need a fresh default tenant, and so does the
    # main contract: the contract asserts zero committed graphs and rows, then
    # leaves the tenant's write-rate bucket empty.  They used to build a second
    # fixture inside the run above; as their own test, the default run builds
    # one (#1467).  On one Linux host, base and change run back to back, the
    # run above went from 48.4-48.5 to 44.6-45.5 seconds and this one takes
    # about 3.4.  Windows is unmeasured, so its budget is twice the Linux one,
    # like the run above.
    test_daemon_http_facts_empty_schema_timeout = 60
    if host_machine.system() == 'windows'
      test_daemon_http_facts_empty_schema_timeout = 120
    endif
    test('daemon-http-facts-empty-schema', test_daemon_http_facts,
      args : ['--empty-schema-only'],
      env : test_daemon_http_facts_env,
      timeout : test_daemon_http_facts_empty_schema_timeout,
    )
    # The graph reconcile route (#1619) needs a provisioned graph, so only a
    # secure-bridge build off Windows registers it, as fact-graph-restore-
    # reconcile.  Its own fixture keeps the main contract's measured time.
    # On macOS (build-1303, Apple M2 Max) it ran 5.42 s and 6.72 s alone and
    # 13.88 s beside daemon-http-facts, -empty-schema and daemon-http-decide.
    # The deadline matches daemon-http-facts until CI has measured it.
    if get_option('enable_secure_duckdb_bridge').enabled() and host_machine.system() != 'windows'
      test('daemon-http-facts-graph-reconcile', test_daemon_http_facts,
        args : ['--graph-reconcile'],
        env : test_daemon_http_facts_env,
        timeout : 120,
      )
    endif
  endif
endif

test_client_audit_daemon_c_args = []
if get_option('enable_audit').allowed()
  test_client_audit_daemon_c_args += '-DWYL_TEST_HAS_AUDIT'
endif

test_client_audit_daemon = executable('test-client-audit-daemon',
  'test-client-audit-daemon.c',
  c_args : test_client_audit_daemon_c_args,
  dependencies : [wyrelog_client_dep],
)

if build_client and host_machine.system() != 'windows'
  glib_compile_schemas_prog = find_program('glib-compile-schemas')

  wyctl_gschema_staged = configure_file(
    input : '../wyrelog/wyctl/org.wyrelog.wyctl.gschema.xml',
    output : 'org.wyrelog.wyctl.gschema.xml',
    copy : true,
  )

  wyctl_gschemas_compiled = custom_target('wyctl-gschemas-compiled',
    input : wyctl_gschema_staged,
    output : 'gschemas.compiled',
    command : [glib_compile_schemas_prog, '--strict',
               '--targetdir=@OUTDIR@', meson.current_build_dir()],
    build_by_default : true,
  )

  wyctl_gsettings_test_env = environment()
  wyctl_gsettings_test_env.set('GSETTINGS_SCHEMA_DIR',
    meson.current_build_dir())
  wyctl_gsettings_test_env.set('GSETTINGS_BACKEND', 'memory')

  if host_machine.system() != 'windows' and get_option('enable_audit').allowed()
    wyrelogd_audit_operator_env = environment()
    wyrelogd_audit_operator_env.set('GSETTINGS_SCHEMA_DIR',
      meson.current_build_dir())
    wyrelogd_audit_operator_env.set('GSETTINGS_BACKEND', 'memory')
    wyrelogd_audit_operator_env.set('PYTHONWARNDEFAULTENCODING', '1')
    wyrelogd_audit_operator_env.set('PYTHONWARNINGS',
      'error::EncodingWarning')
    test('wyrelogd-audit-operator-flow', sh,
      args : [
        meson.current_source_dir() / 'check-wyrelogd-audit-operator-flow.sh',
        wyrelogd_exe.full_path(),
        wyctl_exe.full_path(),
        meson.project_source_root() / 'templates' / 'access',
        python3.full_path(),
      ],
      depends : [wyctl_gschemas_compiled, wyctl_exe, wyrelogd_exe],
      env : wyrelogd_audit_operator_env,
      is_parallel : false,
      timeout : 240,
    )
  endif

  test_wyctl_gschema = executable('test-wyctl-gschema',
    'test-wyctl-gschema.c',
    c_args : [
      '-DWYL_TEST_GSCHEMA_DIR="' + meson.current_build_dir() + '"',
    ],
    dependencies : [glib_dep, gio_dep],
  )

  test('wyctl-gschema', test_wyctl_gschema,
    depends : wyctl_gschemas_compiled,
  )

  test_wyctl_config = executable('test-wyctl-config',
    'test-wyctl-config.c',
    '../wyrelog/wyctl/wyctl-config.c',
    include_directories : include_directories('../wyrelog/wyctl'),
    c_args : [
      '-DWYL_TEST_GLIB_COMPILE_SCHEMAS="' +
        glib_compile_schemas_prog.full_path() + '"',
      '-DWYCTL_CONFIG_TESTING',
    ],
    dependencies : [glib_dep, gio_dep],
  )

  if meson.can_run_host_binaries()
    test('wyctl-config', python3,
      args : [files('run-wyctl-with-private-tmpdir.py'), test_wyctl_config],
      depends : [wyctl_gschemas_compiled, test_wyctl_config],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  else
    test('wyctl-config', test_wyctl_config,
      depends : wyctl_gschemas_compiled,
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  endif

  test_wyctl_token_file_deps = [glib_dep]
  if host_machine.system() == 'windows'
    test_wyctl_token_file_deps += advapi32_dep
  endif
  test_wyctl_token_file = executable('test-wyctl-token-file',
    'test-wyctl-token-file.c',
    '../wyrelog/wyctl/wyctl-token-file.c',
    include_directories : include_directories('../wyrelog/wyctl'),
    dependencies : test_wyctl_token_file_deps,
  )

  test('wyctl-token-file', test_wyctl_token_file)

  test_wyctl_publication = executable('test-wyctl-publication',
    'test-wyctl-publication.c',
    include_directories : [include_directories('../wyrelog'),
      include_directories('../wyrelog/wyctl')],
    dependencies : [wyrelog_dep, sodium_dep, publication_private_dep],
  )

  test('wyctl-publication', test_wyctl_publication)

  # The whole enclosing block is already `host_machine.system() != 'windows'`,
  # so the POSIX publication test lives here directly. The Windows variant is
  # built in its own `system() == 'windows'` block below (issue #559).
  test_wyctl_publication_posix = executable('test-wyctl-publication-posix',
    'test-wyctl-publication-posix.c',
    include_directories : [include_directories('../wyrelog'),
      include_directories('../wyrelog/wyctl')],
    dependencies : [wyrelog_dep, sodium_dep, publication_private_dep],
  )

  if meson.can_run_host_binaries()
    test('wyctl-publication-posix', python3,
      args : [files('run-wyctl-with-private-tmpdir.py'),
        test_wyctl_publication_posix],
      depends : test_wyctl_publication_posix,
    )
  else
    # Let Meson mark this test skipped when no host executable wrapper exists.
    test('wyctl-publication-posix', test_wyctl_publication_posix)
  endif

  test_wyctl_basic = executable('test-wyctl-basic',
    'test-wyctl-basic.c',
    c_args : [
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ],
    dependencies : [glib_dep, gio_dep],
  )

  if meson.can_run_host_binaries()
    test('wyctl-basic', python3,
      args : [files('run-wyctl-with-private-tmpdir.py'), test_wyctl_basic],
      depends : [wyctl_exe, wyctl_gschemas_compiled, test_wyctl_basic],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
    # #1327: a request outlasting libsoup's 60 s I/O timeout.  Each case
    # waits over a minute, so they run apart from wyctl-basic, in slow mode.
    foreach long_request : ['status', 'auth-logout']
      test('wyctl-long-request-' + long_request, python3,
        args : [files('run-wyctl-with-private-tmpdir.py'), test_wyctl_basic,
          '-m', 'slow', '-p', '/wyctl/long-request/' + long_request],
        depends : [wyctl_exe, wyctl_gschemas_compiled, test_wyctl_basic],
        env : wyctl_gsettings_test_env,
        timeout : 180,
      )
    endforeach
    # #1546: the token-file write-fault CLI cases, on their own so the
    # fault-injection CI job can name them. The hook and its hidden flags exist
    # only in enable_fault_injection builds. wyctl-basic runs
    # the same cases in those builds too, so they run twice there; that is
    # accepted to keep this registration a plain filter. The login cases wait
    # out a 1000 ms logout against the one-request fake daemon.
    # test-wyctl-basic does not build on Windows; there
    # wyctl-token-file-windows covers the hook and
    # wyctl-token-file-fault-build the flags (#1559).
    if get_option('enable_fault_injection').allowed() and \
        host_machine.system() != 'windows'
      wyctl_token_file_fault_paths = [
        '/wyctl/tenant-data-credential-write-faults',
        '/wyctl/tenant-data-credential-repeated-fault-flags',
        '/wyctl/login-publication-incomplete-remains',
        '/wyctl/login-publication-skip-aims-access',
        '/wyctl/service-token-output-incomplete-remains',
        '/wyctl/refresh-access-incomplete-remains',
        '/wyctl/refresh-file-replace-incomplete-remains',
        '/wyctl/refresh-access-replace-incomplete-remains',
        '/wyctl/fault-inject-token-file-flag',
      ]
      wyctl_token_file_fault_args = [
        files('run-wyctl-with-private-tmpdir.py'), test_wyctl_basic,
      ]
      foreach fault_path : wyctl_token_file_fault_paths
        wyctl_token_file_fault_args += ['-p', fault_path]
      endforeach
      test('wyctl-token-file-write-faults', python3,
        args : wyctl_token_file_fault_args,
        depends : [wyctl_exe, wyctl_gschemas_compiled, test_wyctl_basic],
        env : wyctl_gsettings_test_env,
        timeout : 120,
      )
    endif
  else
    # Keep Meson's normal cross-build skip behavior without an exe wrapper.
    test('wyctl-basic', test_wyctl_basic,
      depends : [wyctl_exe, wyctl_gschemas_compiled],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  endif

  test_wyctl_service_credential = executable('test-wyctl-service-credential',
    'test-wyctl-service-credential.c',
    c_args : [
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ],
    dependencies : [glib_dep, gio_dep],
  )

  test('wyctl-service-credential', test_wyctl_service_credential,
    depends : [wyctl_exe, wyctl_gschemas_compiled],
    env : wyctl_gsettings_test_env,
    timeout : 60,
  )

  test_wyctl_service_principal = executable('test-wyctl-service-principal',
    'test-wyctl-service-principal.c',
    c_args : [
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ],
    dependencies : [glib_dep, gio_dep, libsoup_dep],
  )

  test('wyctl-service-principal', test_wyctl_service_principal,
    depends : [wyctl_exe, wyctl_gschemas_compiled],
    env : wyctl_gsettings_test_env,
    timeout : 60,
  )

  test_wyctl_mfa = executable('test-wyctl-mfa',
    'test-wyctl-mfa.c',
    c_args : [
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_dep, glib_dep, gio_dep, sqlite_dep, sodium_dep],
  )

  # The MFA harness now exercises the GSettings fallback for --store /
  # --keyprovider (issue #333), so it needs the compiled schema on
  # GSETTINGS_SCHEMA_DIR and the memory backend, just like the
  # wyctl-config / wyctl-basic tests.  Per-test XDG-keyfile fixtures
  # then layer a real GSettings keyfile on top of that schema dir.
  if meson.can_run_host_binaries()
    test('wyctl-mfa', python3,
      args : [files('run-wyctl-with-private-tmpdir.py'), test_wyctl_mfa],
      depends : [wyctl_exe, wyctl_gschemas_compiled, test_wyctl_mfa],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  else
    # Keep Meson's normal cross-build skip behavior without an exe wrapper.
    test('wyctl-mfa', test_wyctl_mfa,
      depends : [wyctl_exe, wyctl_gschemas_compiled],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  endif

  # Drives `wyctl tenant assign-owner' (#1338) as a subprocess against a
  # predecessor policy store whose tenant-owner migration fails closed.
  test_wyctl_tenant_owner = executable('test-wyctl-tenant-owner',
    'test-wyctl-tenant-owner.c',
    c_args : [
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_dep, glib_dep, sqlite_dep],
  )
  if meson.can_run_host_binaries()
    test('wyctl-tenant-owner', python3,
      args : [files('run-wyctl-with-private-tmpdir.py'),
        test_wyctl_tenant_owner],
      depends : [wyctl_exe, wyctl_gschemas_compiled, test_wyctl_tenant_owner],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  else
    test('wyctl-tenant-owner', test_wyctl_tenant_owner,
      depends : [wyctl_exe, wyctl_gschemas_compiled],
      env : wyctl_gsettings_test_env,
      timeout : 60,
    )
  endif

  # Drives `wyctl key status --store' and `wyctl key recover' as a subprocess
  # against an encrypted policy store, fabricating clean-NEW and interrupted
  # OLD+PENDING on-disk states in-process via the rotation crash seam.
  test_wyctl_key = executable('test-wyctl-key',
    'test-wyctl-key.c',
    c_args : [
      '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_dep, glib_dep, gio_dep, sodium_dep],
  )

  test('wyctl-key', test_wyctl_key,
    depends : [wyctl_exe],
    timeout : 60,
  )

  test('wyctl-option-ownership-runtime', python3,
    args : [
      files('test-wyctl-option-ownership.py'),
      wyctl_exe.full_path(),
    ],
    depends : wyctl_exe,
  )

  test('wyctl-runbook-options', python3,
    args : [
      files('test-wyctl-runbook-options.py'),
      wyctl_exe.full_path(),
      meson.project_source_root() / 'docs' / 'operator-runbook.md',
      meson.project_source_root(),
    ],
    depends : wyctl_exe,
    timeout : 60,
  )

  test('offline-restore-runbook', python3,
    args : [
      files('test-offline-restore-runbook.py'),
      wyctl_exe.full_path(),
      meson.project_source_root() / 'docs' / 'fact-offline-restore-runbook.md',
    ],
    depends : wyctl_exe,
    timeout : 60,
  )

  # End-to-end: drives wyctl as a subprocess against an in-process daemon
  # so the policy mutation subcommands exercise the full client -> HTTP
  # -> handler path, including bearer-only credentials and the privileged
  # operator the daemon CLI cannot seed on its own.
  test_wyctl_policy_daemon_c_args = [
    '-DWYL_HAS_DAEMON_HTTP',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
  ]
  # The fact flow leaves a batch the way an old wrong-relation forget did,
  # through the store's SQL seam (#1280), which exists only in the
  # WYL_TEST_HANDLE_SEAMS build of the library.  As for
  # test-daemon-http-facts, that build comes first on the link line so every
  # library symbol resolves to it rather than to the shared library behind
  # the client dependency.
  if get_option('enable_fact_store').allowed()
    test_wyctl_policy_daemon_c_args += ['-DWYL_HAS_FACT_STORE',
      '-DWYL_TEST_HANDLE_SEAMS']
    test_wyctl_policy_daemon_deps = [wyrelog_handle_test_seams_dep]
  else
    test_wyctl_policy_daemon_deps = [wyrelog_dep]
  endif
  test_wyctl_policy_daemon_deps += [
    wyrelog_client_dep,
    libsoup_dep,
    sodium_dep,
    service_session_private_dep,
  ]
  if get_option('enable_fact_store').allowed()
    test_wyctl_policy_daemon_deps += [duckdb_dep, sqlite_dep]
  endif
  test_wyctl_policy_daemon_deps += daemon_http_private_dep
  test_wyctl_policy_daemon = executable('test-wyctl-policy-daemon',
    'test-wyctl-policy-daemon.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    c_args : test_wyctl_policy_daemon_c_args,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_wyctl_policy_daemon_deps,
  )

  # Commands may resolve optional defaults; supply the schema so successful
  # requests exercise a complete installation with no settings diagnostic.
  test('wyctl-policy-daemon', test_wyctl_policy_daemon,
    depends : [wyctl_exe, wyctl_gschemas_compiled],
    env : wyctl_gsettings_test_env,
  )

  # End-to-end: drives `wyctl service-credential issue` against an in-process
  # daemon to prove the CLI -> client -> daemon -> auth chain and the rc->exit
  # mapping. With an authorized operator but no escrow roots the handler passes
  # auth and returns 503 (exit 5); an ungranted operator is denied (exit 4/6).
  # The delta proves the bearer token is accepted and authorization enforced.
  # The delivered=yes escrow receipt is covered by the daemon-http contract and
  # client smoke, which this harness cannot reproduce (no CVK sealing).
  test_wyctl_service_credential_daemon_c_args = [
    '-DWYL_HAS_DAEMON_HTTP',
    # The bearer session must be bound to a real (alphanumeric) tenant so the
    # service subject svc:<tenant>:worker is legal, which login cannot express;
    # the human session/token seeding seams that give such a token are gated
    # behind WYL_TEST_DAEMON_HTTP.
    '-DWYL_TEST_DAEMON_HTTP',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    '-DWYL_TEST_WYCTL_PATH="' + wyctl_exe.full_path() + '"',
  ]
  test_wyctl_service_credential_daemon_deps = [
    wyrelog_dep,
    wyrelog_client_dep,
    libsoup_dep,
    sodium_dep,
    service_session_private_dep,
  ]
  if get_option('enable_fact_store').allowed()
    test_wyctl_service_credential_daemon_c_args += '-DWYL_HAS_FACT_STORE'
    test_wyctl_service_credential_daemon_deps += duckdb_dep
  endif
  test_wyctl_service_credential_daemon_deps += daemon_http_private_dep
  test_wyctl_service_credential_daemon = executable(
    'test-wyctl-service-credential-daemon',
    'test-wyctl-service-credential-daemon.c',
    '../wyrelog/daemon/auth-registry-private.c',
    '../wyrelog/daemon/http.c',
    '../wyrelog/daemon/delta.c',
    '../wyrelog/daemon/fact-status.c',
    c_args : test_wyctl_service_credential_daemon_c_args,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_wyctl_service_credential_daemon_deps,
  )

  test('wyctl-service-credential-daemon', test_wyctl_service_credential_daemon,
    depends : wyctl_exe,
  )
endif

if build_client and host_machine.system() == 'windows'
  # The backend translation unit is compiled directly into the test (rather
  # than linked from publication_private_dep) so the
  # WYL_TEST_WYCTL_PUBLICATION_WINDOWS-gated owner-only predicate hook is
  # available, mirroring how the daemon-http tests pull in http.c. Linking
  # publication_private_dep as well would duplicate the backend symbols.
  test_wyctl_publication_windows = executable('test-wyctl-publication-windows',
    'test-wyctl-publication-windows.c',
    '../wyrelog/wyctl/wyctl-publication-windows-private.c',
    '../wyrelog/wyctl/wyctl-publication-private.c',
    c_args : ['-DWYL_TEST_WYCTL_PUBLICATION_WINDOWS'],
    include_directories : [include_directories('../wyrelog'),
      include_directories('../wyrelog/wyctl')],
    dependencies : [wyrelog_dep, sodium_dep, advapi32_dep],
  )

  test('wyctl-publication-windows', test_wyctl_publication_windows)

  # #1626: the token-file parent anchor must pin its directory. The
  # translation unit is compiled in, as above, so that
  # WYL_TEST_WYCTL_TOKEN_FILE_WINDOWS can declare the test-only anchor hooks.
  test_wyctl_token_file_windows = executable('test-wyctl-token-file-windows',
    'test-wyctl-token-file-windows.c',
    '../wyrelog/wyctl/wyctl-token-file.c',
    c_args : ['-DWYL_TEST_WYCTL_TOKEN_FILE_WINDOWS'],
    include_directories : include_directories('../wyrelog/wyctl'),
    dependencies : [glib_dep, advapi32_dep],
  )

  test('wyctl-token-file-windows', test_wyctl_token_file_windows)
endif

# #1559: wyctl holds the token-file fault hook and its flags exactly when
# enable_fault_injection asks for them. A cross build without a host wrapper
# still searches the files but cannot run wyctl.
if build_client
  wyctl_token_file_fault_build_args = [
    files('check-wyctl-token-file-fault-build.py'),
    get_option('enable_fault_injection').allowed() ? 'present' : 'absent',
    wyctl_exe.full_path(),
    wyctl_exe.full_path() + '.p',
  ]
  if not meson.can_run_host_binaries()
    wyctl_token_file_fault_build_args += '--no-run'
  endif
  test('wyctl-token-file-fault-build', python3,
    args : wyctl_token_file_fault_build_args,
    depends : wyctl_exe,
  )
  test('wyctl-token-file-fault-build-self-test', python3,
    args : [files('check-wyctl-token-file-fault-build.py'), '--self-test'],
  )
endif

if host_machine.system() != 'windows' and build_client
  test('wyctl-status-daemon', sh,
    args : [
      meson.current_source_dir() / 'check-wyctl-status-daemon.sh',
      wyctl_exe.full_path(),
      wyrelogd_exe.full_path(),
      meson.project_source_root() / 'templates' / 'access',
      python3.full_path(),
    ],
    depends : [wyctl_exe, wyrelogd_exe],
  )

  # The offline flow provisions an encrypted store via a production daemon,
  # which requires the fact store to be built in.
  if get_option('enable_fact_store').allowed()
    # Offline service-permission-closure operator flow. The seed helper opens the
    # encrypted store under its KeyProvider to inject an unsafe closure and to
    # read back closure/receipt counts, which the shell harness cannot do against
    # an encrypted store with sqlite3 directly.
    check_service_permission_closure_seed = executable(
      'check-service-permission-closure-seed',
      'check-service-permission-closure-seed.c',
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep],
    )

    # Opens the STOPPED encrypted policy store under its file KeyProvider to
    # print one credential's authoritative NON-SECRET fields (state, generation,
    # verifier, salt) for the packaged service-credential lifecycle e2e harness,
    # which cannot read encrypted store rows with sqlite3 directly.
    check_service_credential_store_inspect = executable(
      'check-service-credential-store-inspect',
      'check-service-credential-store-inspect.c',
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep],
    )

    # Build-guaranteed reader for the packaged service-credential rotation e2e:
    # counts durable audit_events rows for an (action, decision) pair by linking
    # the project's own DuckDB dependency, so the acceptance gate never silently
    # skips on a host that happens to lack a system duckdb CLI.
    check_audit_events_query = executable(
      'check-audit-events-query',
      'check-audit-events-query.c',
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep],
    )

    test('service-permission-closure', sh,
      args : [
        meson.current_source_dir() / 'check-service-permission-closure.sh',
        wyctl_exe.full_path(),
        wyrelogd_exe.full_path(),
        check_service_permission_closure_seed.full_path(),
        python3.full_path(),
      ],
      depends : [
        wyctl_exe, wyrelogd_exe, check_service_permission_closure_seed,
      ],
      is_parallel : false,
      timeout : 120,
    )

    # Packaged, encrypted, end-to-end service-credential lifecycle runtime proof
    # (#382 Unit 1a): bootstrap -> real-TOTP admin -> self-arm -> tenant/principal
    # -> issue -> exchange -> /decide deny -> grant -> /decide allow. The audit
    # sink is exercised end-to-end, so it is additionally gated on enable_audit.
    #
    # Linux is the sole PACKAGED-RUNTIME platform for the service-credential
    # lifecycle e2e suite (#382 Unit 6, docs/service-credential-platform-support.md):
    # macOS and Windows are BUILD-ONLY for these gates. macOS packaged-runtime is
    # not asserted because of documented runtime flakiness (handoff-e2e SIGABRT
    # re-run-passes); the daemon/shell e2e harness is already POSIX-only. The
    # helper exes above stay built (a macOS/Windows-eligible build gate); only the
    # runtime test() registrations below are Linux-only. This gate is enforced by
    # tests/check-service-credential-platform-matrix.py -- do not broaden it (for
    # example back to != 'windows') without updating the frozen matrix doc.
    if host_machine.system() == 'linux' and get_option('enable_audit').allowed()
      if get_option('enable_fact_store').allowed()
        test('human-user-lifecycle-e2e', python3,
          args : [meson.current_source_dir() / 'check-human-user-lifecycle-e2e.py',
            wyrelogd_exe.full_path(), wyctl_exe.full_path(),
            meson.project_source_root() / 'templates' / 'access',
            test_human_user_store.full_path()],
          depends : [wyrelogd_exe, wyctl_exe, test_human_user_store],
          is_parallel : false,
          timeout : 600,
        )
        remote_human_modes = ['tls', 'tls-readonly', 'data-plaintext', 'proxy-unix', 'dev-http']
        if libsoup_dep.version().version_compare('>=3.2')
          remote_human_modes += ['proxy-mtls', 'data-mtls']
        endif
        test('remote-human-ingress-e2e', python3,
          args : [meson.current_source_dir() / 'check-remote-human-ingress-e2e.py',
            wyrelogd_exe.full_path(), wyctl_exe.full_path(),
            meson.project_source_root() / 'templates' / 'access'] + remote_human_modes,
          depends : [wyrelogd_exe, wyctl_exe],
          env : ['WYCTL_DISABLE_GSETTINGS=1', 'GIO_USE_PROXY_RESOLVER=dummy'],
          is_parallel : false,
          timeout : 540,
        )
        # #1477: the owner issues, lists, rotates and revokes data
        # credentials with wyctl; a program exchanges the 0600 file.
        test('tenant-data-credential-e2e', python3,
          args : [meson.current_source_dir() / 'check-tenant-data-credential-e2e.py',
            wyrelogd_exe.full_path(), wyctl_exe.full_path(),
            meson.project_source_root() / 'templates' / 'access',
            wyrelog_log_max.to_string()],
          depends : [wyrelogd_exe, wyctl_exe],
          is_parallel : false,
          timeout : 300,
        )
      endif
      test('service-credential-provider-preflight-e2e', sh,
        args : [
          meson.current_source_dir() / 'check-service-credential-lifecycle-e2e.sh',
          wyrelogd_exe.full_path(),
          wyctl_exe.full_path(),
          check_service_credential_store_inspect.full_path(),
          meson.project_source_root() / 'templates' / 'access',
          python3.full_path(),
          meson.current_source_dir() / 'wyrelog_sc_e2e.py',
          'missing-provider',
        ],
        depends : [
          wyrelogd_exe, wyctl_exe, check_service_credential_store_inspect,
        ],
        is_parallel : false,
        timeout : 300,
      )

      test('service-credential-lifecycle-e2e', sh,
        args : [
          meson.current_source_dir() / 'check-service-credential-lifecycle-e2e.sh',
          wyrelogd_exe.full_path(),
          wyctl_exe.full_path(),
          check_service_credential_store_inspect.full_path(),
          meson.project_source_root() / 'templates' / 'access',
          python3.full_path(),
          meson.current_source_dir() / 'wyrelog_sc_e2e.py',
        ],
        depends : [
          wyrelogd_exe, wyctl_exe, check_service_credential_store_inspect,
        ],
        is_parallel : false,
        timeout : 300,
      )

      # Packaged, encrypted, end-to-end ZERO-SURVIVOR + NO-REFRESH runtime proof
      # (#382 Unit 2): credential revoke / principal disable / tenant seal each
      # leave zero usable or pending service tokens (fresh exchange fails; an
      # already-minted token stops resolving), and a service token has no
      # refresh/renewal path. Same gating as the lifecycle driver.
      test('service-credential-zero-survivor-e2e', sh,
        args : [
          meson.current_source_dir()
            / 'check-service-credential-zero-survivor-e2e.sh',
          wyrelogd_exe.full_path(),
          wyctl_exe.full_path(),
          check_service_credential_store_inspect.full_path(),
          meson.project_source_root() / 'templates' / 'access',
          python3.full_path(),
          meson.current_source_dir() / 'wyrelog_sc_e2e.py',
        ],
        depends : [
          wyrelogd_exe, wyctl_exe, check_service_credential_store_inspect,
        ],
        is_parallel : false,
        timeout : 300,
      )

      # Packaged, encrypted, end-to-end KEYPROVIDER ROOT ROTATION + CREDENTIAL
      # ROTATION + RESTART + AUDIT runtime proof (#382 Unit 3). This is the first
      # test to `wyctl key rotate` a store that CONTAINS a live credential: it
      # proves the populated CVK envelope + credential row survive byte-for-byte,
      # then that `wyctl service-credential rotate` retires A and stands up B
      # across real daemon restarts, with a durable sanitized audit. The audit
      # DuckDB is read with the build-guaranteed check-audit-events-query helper
      # (never a system duckdb CLI), so the gate cannot silently skip. Real TOTP
      # + several daemon boots -> 360s.
      test('service-credential-rotation-e2e', sh,
        args : [
          meson.current_source_dir()
            / 'check-service-credential-rotation-e2e.sh',
          wyrelogd_exe.full_path(),
          wyctl_exe.full_path(),
          check_service_credential_store_inspect.full_path(),
          meson.project_source_root() / 'templates' / 'access',
          python3.full_path(),
          meson.current_source_dir() / 'wyrelog_sc_e2e.py',
          check_audit_events_query.full_path(),
        ],
        depends : [
          wyrelogd_exe, wyctl_exe, check_service_credential_store_inspect,
          check_audit_events_query,
        ],
        is_parallel : false,
        timeout : 360,
      )

      # Packaged, encrypted, end-to-end LEAK SCAN (#382 Unit 5). Runs the full
      # lifecycle prefix (issue -> exchange -> grant -> decide -> rotate),
      # captures a per-run UNIQUE canary for every sensitive value the test can
      # observe (issued + rotated secret, service JWT, bearer header, session
      # id, jti, an injected request-body marker, the admin TOTP seed) and, via
      # store-inspect, the authoritative verifier/salt, then asserts each canary
      # is ABSENT (raw+base64+hex) from EVERY forbidden sink -- facts, audit,
      # recovery records, daemon logs, and all CLI/HTTP capture files -- while
      # confirming the encrypted policy store exposes no plaintext verifier/salt.
      # A single hit is a real secret leak: the scan FAILS LOUD.
      test('service-credential-leak-scan-e2e', sh,
        args : [
          meson.current_source_dir()
            / 'check-service-credential-leak-scan-e2e.sh',
          wyrelogd_exe.full_path(),
          wyctl_exe.full_path(),
          check_service_credential_store_inspect.full_path(),
          meson.project_source_root() / 'templates' / 'access',
          python3.full_path(),
          meson.current_source_dir() / 'wyrelog_sc_e2e.py',
        ],
        depends : [
          wyrelogd_exe, wyctl_exe, check_service_credential_store_inspect,
        ],
        is_parallel : false,
        timeout : 300,
      )

      # Packaged, encrypted, end-to-end LOCAL-PUBLICATION-FAULT + ORPHAN-RECOVERY
      # runtime proof (#382 Unit 4; the #380 orphan-window contract). Arms the
      # compile-gated single-shot #754 seam via --fault-inject-sc-publication-once
      # so a service-credential SERVER-COMMIT succeeds but the post-commit LOCAL
      # publication fails once, then proves NO secret on disk + a
      # restart-surviving, recoverable/revocable orphan keyed by the request id.
      # The daemon runs WITH --production (a real encrypted daemon: the CVK the
      # SC issue needs is wired only under --production). This is registered ONLY
      # when enable_fault_injection is set -- the seam and its flag do not exist
      # in a release build -- ADDITIONALLY to the linux + enable_audit gating of
      # the other SC e2e drivers. Honest status: the packaged SC e2e suite is a
      # documented LOCAL/manual gate today -- the CI --suite wyrelog job does not
      # yet build enable_client/enable_fact_store/enable_fault_injection, so none
      # of these packaged tests run in CI. Wiring them into a Linux CI job is a
      # tracked follow-up; the platform-matrix checker does NOT assert CI enables
      # the option, so it stays honest.
      if get_option('enable_fault_injection').allowed()
        test('service-credential-publication-fault-e2e', sh,
          args : [
            meson.current_source_dir()
              / 'check-service-credential-publication-fault-e2e.sh',
            wyrelogd_exe.full_path(),
            wyctl_exe.full_path(),
            check_service_credential_store_inspect.full_path(),
            meson.project_source_root() / 'templates' / 'access',
            python3.full_path(),
            meson.current_source_dir() / 'wyrelog_sc_e2e.py',
          ],
          depends : [
            wyrelogd_exe, wyctl_exe, check_service_credential_store_inspect,
          ],
          is_parallel : false,
          timeout : 300,
        )
      endif
    endif
  endif

  test('packaged-install-readiness', sh,
    args : [
      meson.current_source_dir() / 'check-packaged-install-readiness.sh',
      wyrelogd_exe.full_path(),
      wyctl_exe.full_path(),
      meson.project_source_root() / 'templates' / 'access',
      meson.project_source_root(),
      python3.full_path(),
    ],
    depends : [wyctl_exe, wyrelogd_exe],
    # This smoke test exercises the packaged template tree, production
    # --check, credential KeyProvider setup, encrypted-store key rotation,
    # and a live daemon readiness probe.  Keep it isolated from the heavier
    # daemon/audit integration tests so CI runner contention does not trip
    # Meson's default 30s timeout while still keeping a bounded deadline.
    is_parallel : false,
    timeout : 60,
  )

  if get_option('enable_audit').allowed() and get_option('enable_fact_store').allowed()
    test('wyrelogd-datalog-product-flow', sh,
      args : [
        meson.current_source_dir() / 'check-wyrelogd-datalog-product-flow.sh',
        wyrelogd_exe.full_path(),
        wyctl_exe.full_path(),
        meson.project_source_root() / 'templates' / 'access',
        python3.full_path(),
      ],
      depends : [wyctl_exe, wyrelogd_exe],
      is_parallel : false,
      # Fresh TOTP proofs must use a new 30-second step after enrollment and
      # each login, so the end-to-end restarts may wait for a step boundary.
      timeout : 180,
    )
  endif

  test('client-audit-daemon', sh,
    args : [
      meson.current_source_dir() / 'check-client-audit-daemon.sh',
      wyrelogd_exe.full_path(),
      test_client_audit_daemon.full_path(),
      meson.project_source_root() / 'templates' / 'access',
      python3.full_path(),
    ],
    depends : [wyrelogd_exe, test_client_audit_daemon],
  )
endif

if build_client and get_option('enable_audit').allowed() and get_option('enable_fact_store').allowed()
  test('recursive-rule-packs-e2e', python3,
    args : [meson.current_source_dir() / 'check-recursive-rule-packs-e2e.py',
      wyrelogd_exe.full_path(), wyctl_exe.full_path(),
      meson.project_source_root() / 'templates' / 'access'],
    depends : [wyctl_exe, wyrelogd_exe],
    is_parallel : false,
    timeout : 600,
  )
endif


test_traits_compile = executable('test-traits-compile',
  'test-traits-compile.c',
  dependencies : [wyrelog_dep],
)

test('traits-compile', test_traits_compile)

test_human_user_session = executable('test-human-user-session',
  'test-human-user-session.c',
  c_args : ['-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"'],
  dependencies : [wyrelog_dep, sqlite_dep, service_session_private_dep],
)
test('human-user-session', test_human_user_session,
  timeout : 90,
  is_parallel : host_machine.system() != 'windows',
)



test_policy_store = executable('test-policy-store',
  'test-policy-store.c',
  'fact-test-support.c',
  c_args : [
    '-DWYL_TEST_SQLITE_SCHEMA_PATH="' + meson.project_source_root() / 'templates' / 'access' / 'sqlite-schema.sql' + '"',
  ] + fact_test_support_c_args,
  dependencies : [wyrelog_dep, sqlite_dep] + fact_test_support_deps,
)

test('policy-store', test_policy_store,
  timeout : 90,
)

test_policy_graph_authority = executable('test-policy-graph-authority',
  'test-policy-graph-authority.c',
  'fact-test-support.c',
  include_directories : include_directories('../wyrelog'),
  c_args : fact_test_support_c_args,
  dependencies : [wyrelog_handle_test_seams_dep, sqlite_dep, sodium_dep]
    + fact_test_support_deps,
)

# The two 19-stage migration matrices took 43.22s and 35.19s on Windows,
# exhausting the aggregate's 90s budget before the remaining cases finished.
# Run each matrix with its own bounded deadline and exclude it from the base.
# Keep Windows serialization so other suites cannot consume their budget.
test('policy-graph-authority', test_policy_graph_authority,
  args : ['-s', '/policy/graph-authority/pre-windows-provisioning-migration',
          '-s', '/policy/graph-authority/windows-provisioning-migration'],
  timeout : 120,
  is_parallel : host_machine.system() != 'windows',
)
test('policy-store-close-ownership', python3,
  args : files('test-policy-store-close-ownership.py'),
)

test_fact_open_concurrent_process = executable('test-fact-open-concurrent-process',
  'test-fact-open-concurrent-process.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep],
)

test('fact-open-concurrent-process', test_fact_open_concurrent_process,
  timeout : 30,
  is_parallel : false,
)
test('policy-graph-authority-pre-windows-provisioning-migration', test_policy_graph_authority,
  args : ['-p', '/policy/graph-authority/pre-windows-provisioning-migration'],
  timeout : 90,
  is_parallel : host_machine.system() != 'windows',
)
test('policy-graph-authority-windows-provisioning-migration', test_policy_graph_authority,
  args : ['-p', '/policy/graph-authority/windows-provisioning-migration'],
  timeout : 90,
  is_parallel : host_machine.system() != 'windows',
)

test_fact_graph_locator = executable('test-fact-graph-locator',
  'test-fact-graph-locator.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)

# Cases that cannot run on macOS yet call g_test_skip there.  Under the
# exit-code protocol meson sees only the exit status, so a skipped case reads
# as a pass.  TAP lets meson record each case and its SKIP.
test('fact-graph-locator', test_fact_graph_locator,
  args : ['--tap'],
  protocol : 'tap',
)

test_offline_restore_stage = executable('test-fact-offline-restore-stage',
  'test-fact-offline-restore-stage.c',
  'fact-test-support.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
# TAP for the same reason as fact-graph-locator.
test('fact-offline-restore-stage', test_offline_restore_stage,
  args : ['--tap'],
  protocol : 'tap',
)

test_fact_artifact_transition_names = executable(
  'test-fact-artifact-transition-names',
  'test-fact-artifact-transition-names.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-transition-names', test_fact_artifact_transition_names)

test_fact_artifact_transition_driver = executable(
  'test-fact-artifact-transition-driver',
  'test-fact-artifact-transition-driver.c',
  'fact-artifact-transition-driver-fixture.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-transition-driver', test_fact_artifact_transition_driver)
test('fact-artifact-transition-driver-wiring', python3,
  args : [
    meson.current_source_dir() / 'test-fact-artifact-transition-driver-wiring.py',
    meson.project_source_root(),
  ],
  timeout : 120,
)
test('fact-artifact-transition-driver-wiring-self', python3,
  args : [
    meson.current_source_dir() / 'test-fact-artifact-transition-driver-wiring.py',
    '--self-test',
    meson.project_source_root(),
  ],
  timeout : 300,
)

if host_machine.system() != 'windows'
  test_fact_artifact_transition_posix = executable(
    'test-fact-artifact-transition-posix',
    'test-fact-artifact-transition-posix.c',
    'fact-artifact-transition-driver-fixture.c',
    'fact-test-support.c',
    include_directories : include_directories('../wyrelog'),
    c_args : fact_test_support_c_args,
    dependencies : [wyrelog_dep] + fact_test_support_deps,
  )
  # TAP, as for fact-graph-locator, so meson records each case and would
  # show a host skip as SKIP rather than a pass.
  test('fact-artifact-transition-posix', test_fact_artifact_transition_posix,
    args : ['--tap'],
    protocol : 'tap',
  )
endif

# The lens needs an anchored Darwin graph directory (#1303 remount).
if host_machine.system() == 'darwin'
  test_fact_artifact_transition_posix_lens = executable(
    'test-fact-artifact-transition-posix-lens',
    'test-fact-artifact-transition-posix-lens.c',
    'fact-test-support.c',
    include_directories : include_directories('../wyrelog'),
    c_args : fact_test_support_c_args,
    dependencies : [wyrelog_dep] + fact_test_support_deps,
    link_with : darwin_foreign_owner,
  )
  test('fact-artifact-transition-posix-lens',
    test_fact_artifact_transition_posix_lens)
endif

if host_machine.system() == 'windows'
  test_fact_artifact_transition_windows = executable(
    'test-fact-artifact-transition-windows',
    'test-fact-artifact-transition-windows.c',
    'fact-artifact-transition-driver-fixture.c',
    'fact-test-support.c',
    include_directories : include_directories('../wyrelog'),
    c_args : fact_test_support_c_args,
    dependencies : [wyrelog_handle_test_seams_dep] + fact_test_support_deps,
  )
  test('fact-artifact-transition-windows', test_fact_artifact_transition_windows)
endif

test_fact_artifact_main_transition = executable(
  'test-fact-artifact-main-transition',
  'test-fact-artifact-main-transition.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-main-transition', test_fact_artifact_main_transition)

test_fact_artifact_durability = executable('test-fact-artifact-durability',
  'test-fact-artifact-durability.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-durability-contract', test_fact_artifact_durability)

test_fact_artifact_durability_journal_codec = executable(
  'test-fact-artifact-durability-journal-codec',
  'test-fact-artifact-durability-journal-codec.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-durability-journal-codec',
  test_fact_artifact_durability_journal_codec)

test_fact_artifact_inventory = executable('test-fact-artifact-inventory',
  'test-fact-artifact-inventory.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-inventory-contract', test_fact_artifact_inventory)

test_fact_artifact_inventory_consumers = executable(
  'test-fact-artifact-inventory-consumers',
  'test-fact-artifact-inventory-consumers.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep],
)
test('fact-artifact-inventory-consumer-contract',
  test_fact_artifact_inventory_consumers)

test('fact-artifact-inventory-consumer-wiring', python3,
  args : [
    meson.current_source_dir() / 'test-fact-artifact-inventory-consumer-wiring.py',
    meson.project_source_root(),
  ],
)
test('fact-artifact-inventory-consumer-wiring-self', python3,
  args : [
    meson.current_source_dir() / 'test-fact-artifact-inventory-consumer-wiring.py',
    '--self-test',
    meson.project_source_root(),
  ],
  timeout : 120,
)

test_fact_artifact_namespace = executable('test-fact-artifact-namespace',
  'test-fact-artifact-namespace.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_handle_test_seams_dep],
)
test('fact-artifact-namespace', test_fact_artifact_namespace)
if host_machine.system() != 'windows'
  test('fact-artifact-namespace-inventory', test_fact_artifact_namespace,
    args : ['-p', '/fact-artifact-namespace/inventory-provider'],
  )
endif
if host_machine.system() == 'windows' and win_artifact_test_hooks_opt.allowed()
  # This is intentionally separate from test-fact-artifact-namespace: that
  # historical POSIX test is compiled out on Windows and cannot prove native
  # HANDLE ownership or runtime behavior.
  #
  # It also requires enable_windows_artifact_test_hooks (#741): every case in
  # this binary runs through the WinFaultGuard fixture, which disarms every
  # native artifact fault family between cases.
  #
  # To support both default_library=static and default_library=shared on
  # Windows without exporting private test-only symbols from libwyrelog.dll,
  # this binary links against wyrelog_handle_test_seams_dep (#654).
  # fact-test-support.c is compiled in rather than linked: it defines only
  # wyl_test_* helpers and calls no private wyrelog symbol, so it does not
  # disturb the wyrelog_handle_test_seams_dep linkage above.  The pair cases
  # need its wyl_test_make_secure_fact_root to get a resolver-acceptable root.
  test_fact_artifact_namespace_windows = executable(
    'test-fact-artifact-namespace-windows',
    'test-fact-artifact-namespace-windows.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep] + fact_test_support_deps,
  )
  windows_appverifier_probe_dll = shared_module(
    'test-windows-appverifier-probe-dll',
    'windows-appverifier-probe-dll.c',
    name_prefix : '',
  )
  windows_appverifier_probe = executable(
    'test-windows-appverifier-probe',
    'windows-appverifier-probe.c',
  )
  test('fact-artifact-namespace-windows',
    test_fact_artifact_namespace_windows,
    timeout : 120,
  )
  # Keep the long lifecycle subjects independently observable.  Each filtered
  # invocation is a separate process, so a fatal assertion in one subject
  # cannot suppress the remaining coverage in the CI matrix.
  foreach lifecycle_case : [
    ['main-sidecar', '/fact/artifact-namespace/windows/namespace/main-sidecar'],
    ['sidecar-replacement-isolated', '/fact/artifact-namespace/windows/sidecar/replacement-isolated'],
    ['temp-binding-replacement-isolated', '/fact/artifact-namespace/windows/temp-binding/replacement-isolated'],
    ['lock-entry-replacement-isolated', '/fact/artifact-namespace/windows/namespace/lock-entry-replacement-isolated'],
    ['temp-token-real-crash-recovery', '/fact/artifact-namespace/windows/namespace/temp-token-real-crash-recovery'],
    ['cross-process', '/fact/artifact-namespace/windows/lock-domain/cross-process'],
    ['temp-root-spill-child-capabilities', '/fact/artifact-namespace/windows/temp-root/spill-child-capabilities'],
    ['temp-root-wrapper-ownership', '/fact/artifact-namespace/windows/temp-root/wrapper-ownership'],
    ['mutation-handle-lifetime', '/fact/artifact-namespace/windows/mutation-handle-lifetime'],
    ['inventory', '/fact/artifact-namespace/windows/inventory'],
  ]
    test('fact-artifact-namespace-windows-' + lifecycle_case[0],
      test_fact_artifact_namespace_windows,
      args : ['-p', lifecycle_case[1]],
      is_parallel : false,
      timeout : 120,
    )
  endforeach
endif

subprocess_test_env = environment()
if host_machine.system() == 'windows'
  glib_genmarshal = glib_dep.get_variable(
    pkgconfig : 'glib_genmarshal',
    default_value : '',
  )
  if glib_genmarshal != '' and fs.is_absolute(glib_genmarshal)
    subprocess_test_env.prepend('PATH',
      fs.parent(glib_genmarshal),
      separator : ';',
    )
  endif
endif

fact_root_writer_lease_c_args = fact_test_support_c_args + [
  # The handle-open step lines are WYL_LOG_ERROR records; tell the test
  # whether the library compiled them in.
  '-DWYL_LOG_MAX_LEVEL=' + wyrelog_log_max.to_string(),
]
fact_root_writer_lease_depends = []
fact_root_writer_lease_deps = [wyrelog_dep, glib_dep, gio_dep, sqlite_dep]
if get_option('enable_fact_store').allowed()
  fact_root_writer_lease_c_args += [
    '-DWYL_HAS_FACT_STORE',
    '-DWYL_TEST_WYRELOGD_PATH="' + wyrelogd_exe.full_path() + '"',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ]
  fact_root_writer_lease_depends += wyrelogd_exe
  fact_root_writer_lease_deps += duckdb_dep
endif

test_fact_root_writer_lease = executable('test-fact-root-writer-lease',
  'test-fact-root-writer-lease.c',
  'fact-test-support.c',
  c_args : fact_root_writer_lease_c_args,
  include_directories : include_directories('../wyrelog'),
  dependencies : fact_root_writer_lease_deps + fact_test_support_deps,
)

test('fact-root-writer-lease', test_fact_root_writer_lease,
  depends : fact_root_writer_lease_depends,
  env : subprocess_test_env,
  timeout : 60,
)

test('fact-root-writer-lease-boundary', python3,
  args : [files('test-fact-root-writer-lease-boundary.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env,
)

test('fact-publication-lock-order-boundary', python3,
  args : [files('test-fact-publication-lock-order-boundary.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env,
)

test_fact_reconcile_move = executable('test-fact-reconcile-move',
  'test-fact-reconcile-move.c',
  'fact-test-support.c',
  c_args : fact_test_support_c_args,
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, glib_dep, gio_dep, sqlite_dep]
    + fact_test_support_deps,
)

test('fact-reconcile-move', test_fact_reconcile_move,
  timeout : 120,
)

if host_machine.system() == 'windows'
  fact_graph_locator_windows_env = environment()
  fact_graph_locator_windows_env.set(
    'G_MESSAGES_DEBUG',
    'wyrelog-fact-resolver',
  )

  test_fact_graph_locator_windows = executable(
    'test-fact-graph-locator-windows',
    'test-fact-graph-locator-windows.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, advapi32_dep],
  )

  test('fact-graph-locator-windows', test_fact_graph_locator_windows,
    env : fact_graph_locator_windows_env,
    timeout : 90,
  )
endif

test_policy_store_service_schema = executable('test-policy-store-service-schema',
  'test-policy-store-service-schema.c',
  c_args : [
    '-DWYL_TEST_SQLITE_SCHEMA_PATH="' + meson.project_source_root() / 'templates' / 'access' / 'sqlite-schema.sql' + '"',
  ],
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep],
)

test('policy-store-service-schema', test_policy_store_service_schema,
  timeout : 90,
)

test_service_permission_receipt = executable('test-service-permission-receipt',
  'test-service-permission-receipt.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep],
)

test('service-permission-receipt', test_service_permission_receipt,
  timeout : 90,
)

test_service_permission_manifest = executable('test-service-permission-manifest',
  'test-service-permission-manifest.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep],
)

test('service-permission-manifest', test_service_permission_manifest,
  timeout : 90,
)

test_service_permission_maintenance = executable('test-service-permission-maintenance',
  'test-service-permission-maintenance.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep],
)

test('service-permission-maintenance', test_service_permission_maintenance,
  timeout : 90,
)

test_fact_schema = executable('test-fact-schema',
  'test-fact-schema.c',
  'fact-test-support.c',
  c_args : fact_test_support_c_args,
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep] + fact_test_support_deps,
)

test('fact-schema', test_fact_schema)

legacy_rule_pack_root = 'fixtures/rule-pack-reader-6201ee46'
test_fact_rule_pack_legacy_reader = executable('test-fact-rule-pack-legacy-reader',
  'test-fact-rule-pack-legacy-reader.c',
  legacy_rule_pack_root / 'fact/rule-pack-private.c',
  legacy_rule_pack_root / 'fact/graph-program-private.c',
  include_directories : [include_directories(legacy_rule_pack_root),
    include_directories('..'), include_directories('../wyrelog')],
  dependencies : [glib_dep, gio_dep, sqlite_dep, wirelog_dep],
)
test('rule-pack-legacy-fixture-provenance', python3,
  args : [files('check-rule-pack-legacy-fixture.py'), meson.project_source_root()])

fact_rule_pack_store_sources = []
if not get_option('enable_fact_store').allowed()
  # Keep storage compatibility coverage when the production reader is disabled.
  fact_rule_pack_store_sources += files(
    '../wyrelog/fact/rule-pack-private.c',
    '../wyrelog/fact/graph-program-private.c',
  )
endif
test_fact_rule_pack_store = executable('test-fact-rule-pack-store',
  'test-fact-rule-pack-store.c',
  'fact-test-support.c',
  fact_rule_pack_store_sources,
  c_args : fact_test_support_c_args,
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep, wirelog_dep] + fact_test_support_deps,
)

test('fact-rule-pack-store', test_fact_rule_pack_store,
  args : [test_fact_rule_pack_legacy_reader], timeout : 120)

if get_option('enable_fact_store').allowed()
  test_fact_provisioning = executable('test-fact-provisioning',
    'test-fact-provisioning.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    # provisioning-private.h includes the DuckDB-backed store identity
    # contract.  Link the configured DuckDB dependency explicitly so the
    # header's include path is available on Windows as well as POSIX.
    dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep]
      + fact_test_support_deps,
  )
  test('fact-provisioning', test_fact_provisioning)

  test_fact_store_identity_core = executable('test-fact-store-identity-core',
    'test-fact-store-identity-core.c',
    '../wyrelog/fact/store-identity-private.c',
    include_directories : include_directories('..', '../wyrelog'),
    dependencies : [glib_dep, duckdb_dep],
  )
  test('fact-store-identity-core', test_fact_store_identity_core)

  test_fact_reconcile = executable('test-fact-reconcile',
    'test-fact-reconcile.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, sqlite_dep],
  )
  test('fact-reconcile', test_fact_reconcile)

  test_fact_store = executable('test-fact-store',
    'test-fact-store.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, duckdb_dep,
      sqlite_dep],
  )

  # Serialized on Windows for the reason given above the policy aggregate.
  # This runner shows no growth regression -- 32 to 39 seconds before and
  # after the policy test's step change -- so its one recorded overrun is a
  # contention sample, which is precisely what serialization addresses.
  # DuckDB 2.0 doubled this case's runtime (#1449): 30.6 to 60.7 seconds with
  # the source-built DuckDB and 28.9 to 45.7 with the prebuilt one, at one
  # wyrelog commit on one Linux host.  Only the other hosts get that headroom:
  # the Windows deadline is bound to its hosted-runner measurements by
  # test-windows-ci-timeout-boundary.py, which hold 21.14 seconds against 60
  # and have not been re-taken on 2.0.
  test('fact-store', test_fact_store,
    timeout : host_machine.system() == 'windows' ? 60 : 120,
    is_parallel : host_machine.system() != 'windows',
  )

  test_fact_store_duckdb_hardening = executable(
    'test-fact-store-duckdb-hardening',
    'test-fact-store-duckdb-hardening.c',
    c_args : ['-DWYL_TEST_HANDLE_SEAMS'],
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep],
  )

  test('fact-store-duckdb-hardening', test_fact_store_duckdb_hardening,
    timeout : 60,
  )
  test('fact-store-duckdb-autoload-runtime', python3,
    args : [
      files('test-fact-store-duckdb-autoload-runtime.py'),
      '--duckdb-source', duckdb_provider,
      test_fact_store_duckdb_hardening,
    ],
    timeout : 60,
  )
  test('fact-store-duckdb-autoload-runtime-self-test', python3,
    args : [
      files('test-fact-store-duckdb-autoload-runtime.py'),
      '--self-test',
    ],
  )
  test('fact-store-duckdb-hardening-boundary', python3,
    args : [
      files('test-fact-store-duckdb-hardening-boundary.py'),
      meson.project_source_root(),
    ],
  )
  test('fact-store-duckdb-hardening-boundary-self-test', python3,
    args : [
      files('test-fact-store-duckdb-hardening-boundary.py'),
      '--self-test',
      meson.project_source_root(),
    ],
  )

  test_fact_store_poison = executable('test-fact-store-poison',
    'test-fact-store-poison.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, duckdb_dep,
      sqlite_dep],
  )

  test('fact-store-poison', test_fact_store_poison,
    timeout : 60,
  )

  test_fact_store_forget_transaction = executable(
    'test-fact-store-forget-transaction',
    'test-fact-store-forget-transaction.c',
    c_args : ['-DWYL_TEST_HANDLE_SEAMS'],
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep],
  )

  # Registered on Windows again.  It was compile-only because pinned DuckDB
  # cross-checks a de Bruijn result against __builtin_clzl, whose argument is
  # 32-bit under clang-cl's LLP64 -- so the oracle was wrong, not the result.
  # Patch 0003 moves that check to __builtin_clzll.
  test('fact-store-forget-transaction',
    test_fact_store_forget_transaction,
    timeout : 60,
  )

  # Links the seams archive rather than the shipped library: the ambiguous
  # durable-write branch is unreachable without a fault on the policy write,
  # and that seam exists only under WYL_TEST_HANDLE_SEAMS.
  graph_seal_c_args = ['-DWYL_HAS_FACT_STORE', '-DWYL_TEST_HANDLE_SEAMS']
  # Provisioned-owner jobs must exercise real provisioning rather than the
  # legacy fixture when secure storage is enabled.
  if get_option('enable_secure_duckdb_bridge').enabled()
    graph_seal_c_args += ['-DWYL_HAS_SECURE_DUCKDB_BRIDGE']
  endif
  test_fact_graph_seal = executable('test-fact-graph-seal',
    'test-fact-graph-seal.c',
    'fact-test-support.c',
    c_args : graph_seal_c_args + fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep]
        + fact_test_support_deps,
  )

  # Serialized on Windows for the reason given above the fact-store
  # aggregate.  The previous 90-second deadline expired at 90.13 seconds in
  # run 35308864748 after the suite had passed every case reported in its
  # log.  Move the ceiling to 120 seconds, preserving the 29.87-second
  # headroom that the earlier 60.13-second observation had under the old
  # ceiling.  The earlier 51-second sample was also a queue-contended run,
  # not an assertion failure.
  #
  # Do not read a future expiry here as this test's own cost without
  # checking three things first.  One is the same run's other serialized
  # tests.  fact-store is already serialized and shares the machine with
  # nothing, yet across the runs around this one it ranged 15.82 to 20.59
  # seconds, reached 43.72 in the run that expired, and had already
  # reached 45.19 two days earlier: a slow runner can expire a deadline
  # that no amount of isolation protects.  Two is this test's own case
  # count, which was 19 when the 9.11 seconds was measured -- a mean of
  # 0.48 seconds a case, and about 0.6 for the nine slowest.  Past roughly
  # 40 cases the old margin is gone; the measured expiry is therefore
  # recorded in the ceiling table in the boundary checker.
  # Three is those nine slow cases themselves, which ran 0.50 to 0.72
  # seconds.  At an unchanged case count, one outside that band -- or more
  # than nine of them, since GLib only reports cases over 0.5 and a
  # regression can enter the band from below -- is a per-case regression,
  # and neither of the first two checks will show it.
  test('fact-graph-seal', test_fact_graph_seal,
    timeout : 120,
    is_parallel : host_machine.system() != 'windows',
  )

  if get_option('enable_secure_duckdb_bridge').enabled() and host_machine.system() != 'windows'
    test_fact_seal_unseal_coordination = executable('test-fact-seal-unseal-coordination',
      'test-fact-seal-unseal-coordination.c',
      'fact-test-support.c',
      c_args : ['-DWYL_HAS_FACT_STORE', '-DWYL_HAS_SECURE_DUCKDB_BRIDGE',
        '-DWYL_TEST_HANDLE_SEAMS'] + fact_test_support_c_args,
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep]
          + fact_test_support_deps,
    )
    test('fact-seal-unseal-coordination', test_fact_seal_unseal_coordination,
      timeout : 90,
    )
  endif

  # The recovery of a forced graph for restore (#1619).  Its cases need a
  # provisioned graph, so they live apart from fact-graph-seal, whose case
  # count and Windows ceiling are measured; only the handle's no-root-lease
  # refusal, which needs no bridge, stays there.
  if get_option('enable_secure_duckdb_bridge').enabled() and host_machine.system() != 'windows'
    test_fact_graph_restore_reconcile = executable(
      'test-fact-graph-restore-reconcile',
      'test-fact-graph-restore-reconcile.c',
      'fact-test-support.c',
      c_args : ['-DWYL_HAS_FACT_STORE', '-DWYL_HAS_SECURE_DUCKDB_BRIDGE',
        '-DWYL_TEST_HANDLE_SEAMS'] + fact_test_support_c_args,
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep]
          + fact_test_support_deps,
    )
    # 24 cases ran 34.88 s and 33.79 s alone on macOS (build-1303, about
    # 1.4 s a case); loaded full runs have taken two to three times a
    # suite's own cost, so 150 s keeps room above 105 s.  Recount before
    # raising it.
    test('fact-graph-restore-reconcile', test_fact_graph_restore_reconcile,
      timeout : 150,
    )
  endif

  test_fact_compound = executable('test-fact-compound',
    'test-fact-compound.c',
    c_args : [
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, duckdb_dep,
      sqlite_dep],
  )

  test('fact-compound', test_fact_compound)

  test_fact_replay_c_args = ['-DWYL_HAS_FACT_STORE'] + fact_test_support_c_args
  if get_option('enable_secure_duckdb_bridge').enabled()
    test_fact_replay_c_args += '-DWYL_HAS_SECURE_DUCKDB_BRIDGE'
  endif

  test_fact_graph_program = executable('test-fact-graph-program',
    'test-fact-graph-program.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep],
  )
  test('fact-graph-program', test_fact_graph_program)

  test_fact_rule_pack = executable('test-fact-rule-pack',
    'test-fact-rule-pack.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, wirelog_dep],
  )
  test('fact-rule-pack', test_fact_rule_pack)

  test_fact_replay = executable('test-fact-replay',
    'test-fact-replay.c',
    'fact-test-support.c',
    '../wyrelog/daemon/fact-status.c',
    # Keep this consumer audit-macro-unaware to cover cross-TU layout stability.
    c_args : test_fact_replay_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, duckdb_dep, sqlite_dep]
        + fact_test_support_deps,
  )

  # Raised from 60 for issue #546: the new concurrent isolation case runs two
  # mutation workers plus a status observer.  ~14s here, but this suite is
  # also run under ASan/UBSan, where that multiplies past 60.
  test_fact_replay_timeout = 120
  if host_machine.system() == 'windows'
    test_fact_replay_timeout = 180
  endif
  test('fact-replay', test_fact_replay,
    args : ['-x', '/fact-replay/recursive',
            '-x', '/fact-replay/single-graph-refresh-race',
            '-x', '/fact-replay/mutation-isolation-concurrent'],
    timeout : test_fact_replay_timeout,
    is_parallel : host_machine.system() != 'windows')
  # Recursive production coverage added ~100s to the sanitizer replay suite
  # (340s against its multiplied 360s deadline). Isolate it without dropping
  # cases or enlarging deadlines so both groups keep useful CI headroom.
  test('fact-recursive-replay', test_fact_replay,
    args : ['-p', '/fact-replay/recursive'],
    timeout : test_fact_replay_timeout,
    is_parallel : host_machine.system() != 'windows')
  test('fact-replay-mutation-races', test_fact_replay,
    args : ['-p', '/fact-replay/single-graph-refresh-race',
            '-p', '/fact-replay/mutation-isolation-concurrent'],
    timeout : test_fact_replay_timeout)

  test_fact_replay_scheduler = executable('test-fact-replay-scheduler',
    'test-fact-replay-scheduler.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep],
  )

  test('fact-replay-scheduler', test_fact_replay_scheduler, timeout : 30)

  # The lock matrix drives the provisioned secure publication path and its
  # test-only synchronization seams.  Keep it behind the secure bridge so a
  # prebuilt/off-bridge configuration cannot advertise evidence it cannot
  # exercise; this unit is currently registered only for the POSIX artifact
  # implementation until a native Windows child harness is added.
  if get_option('enable_secure_duckdb_bridge').enabled() and host_machine.system() != 'windows'
    test_fact_publication_lock_matrix = executable(
      'test-fact-publication-lock-matrix',
      'test-fact-publication-lock-matrix.c',
      'fact-test-support.c',
      c_args : [
        '-DWYL_HAS_FACT_STORE',
        '-DWYL_HAS_SECURE_DUCKDB_BRIDGE',
        '-DWYL_TEST_HANDLE_SEAMS',
      ] + fact_test_support_c_args,
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep,
        dependency('gio-unix-2.0')]
          + fact_test_support_deps,
    )

    test('fact-publication-lock-matrix',
      test_fact_publication_lock_matrix,
      timeout : 180,
      is_parallel : false,
    )
  endif

  test('fact-sealed-provisioned-forget-boundary', python3,
    args : [files('test-fact-sealed-provisioned-forget-boundary.py'),
      meson.project_source_root()],
    env : python_strict_encoding_env,
  )
  test('fact-sealed-provisioned-forget-boundary-self-test', python3,
    args : [files('test-fact-sealed-provisioned-forget-boundary.py'),
      meson.project_source_root(), '--self-test'],
    env : python_strict_encoding_env,
  )

  test_fact_runtime = executable('test-fact-runtime',
    'test-fact-runtime.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep],
  )

  test('fact-runtime', test_fact_runtime, timeout : 60)

  test_fact_tenant_admission = executable('test-fact-tenant-admission',
    'test-fact-tenant-admission.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, wirelog_dep],
  )
  test('fact-tenant-admission', test_fact_tenant_admission, timeout : 60)
endif

if get_option('enable_secure_duckdb_bridge').enabled()
  if host_machine.system() == 'darwin'
    test_fact_darwin_provisioned_pair = executable(
      'test-fact-darwin-provisioned-pair',
      'test-fact-darwin-provisioned-pair.c',
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep],
    )
    test('fact-darwin-provisioned-pair',
      test_fact_darwin_provisioned_pair,
      timeout : 120,
    )
  endif
  test_secure_duckdb_artifact_contract = executable(
    'test-secure-duckdb-artifact-contract',
    'test-secure-duckdb-artifact-contract.cc',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep],
    override_options : ['cpp_std=c++17'],
  )
  test('secure-duckdb-artifact-contract',
    test_secure_duckdb_artifact_contract)
  test_secure_duckdb_bridge = executable('test-secure-duckdb-bridge',
    'test-secure-duckdb-bridge.c',
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, duckdb_dep],
  )
  test('secure-duckdb-bridge', test_secure_duckdb_bridge)
  test_fact_offline_restore_stage_metadata = executable(
    'test-fact-offline-restore-stage-metadata',
    'test-fact-offline-restore-stage-metadata.cc',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, duckdb_dep] + fact_test_support_deps,
    override_options : ['cpp_std=c++17'],
  )
  test('fact-offline-restore-stage-metadata',
    test_fact_offline_restore_stage_metadata,
    timeout : 120,
  )
  test_fact_offline_restore_stage_replay = executable(
    'test-fact-offline-restore-stage-replay',
    'test-fact-offline-restore-stage-replay.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, duckdb_dep] + fact_test_support_deps,
  )
  test('fact-offline-restore-stage-replay',
    test_fact_offline_restore_stage_replay,
    timeout : 120,
  )
  test_fact_restore_replay_provider_parity = executable(
    'test-fact-restore-replay-provider-parity',
    'test-fact-restore-replay-provider-parity.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, duckdb_dep] + fact_test_support_deps,
  )
  test('fact-restore-replay-provider-parity',
    test_fact_restore_replay_provider_parity,
    timeout : 120,
  )
  test_secure_duckdb_recording_filesystem = executable(
    'test-secure-duckdb-recording-filesystem',
    'test-secure-duckdb-recording-filesystem.cc',
    cpp_args : ['-DWYL_DUCKDB_SOURCE_BUILD=1'],
    dependencies : [glib_dep, gio_dep, duckdb_dep],
    override_options : ['cpp_std=c++17'],
  )
  # Hosted Windows run 43001964834 exceeded the inherited 30s deadline
  # after 10/15 cases (spill and UTF-8 lifecycle alone used >21s).
  # Serialize this I/O aggregate and retain a finite native deadline.
  test('secure-duckdb-recording-filesystem',
    test_secure_duckdb_recording_filesystem,
    is_parallel : host_machine.system() != 'windows',
    timeout : host_machine.system() == 'windows' ? 120 : 30,
  )
  test_fact_provisioning_construct = executable(
    'test-fact-provisioning-construct',
    'test-fact-provisioning-construct.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep]
      + fact_test_support_deps,
  )
  test('fact-provisioning-construct', test_fact_provisioning_construct,
    timeout : 60,
  )
  if host_machine.system() == 'windows' and win_artifact_test_hooks_opt.allowed()
    # Exact provisioned-pair -> native namespace -> production secure
    # filesystem route. Link only the full-source test-seam archive so this
    # executable has one private implementation and no shipped-library twin.
    test_secure_duckdb_temp_child_windows = executable(
      'test-secure-duckdb-temp-child-windows',
      'test-secure-duckdb-temp-child-windows.cc',
      'fact-test-support.c',
      c_args : fact_test_support_c_args,
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep]
        + fact_test_support_deps,
      override_options : ['cpp_std=c++17'],
    )
    test('secure-duckdb-temp-child-windows',
      test_secure_duckdb_temp_child_windows,
      timeout : 120,
    )
  endif
  test_secure_duckdb_filesystem = executable(
    'test-secure-duckdb-filesystem',
    'test-secure-duckdb-filesystem.cc',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_dep, duckdb_dep] + fact_test_support_deps,
    override_options : ['cpp_std=c++17'],
  )
  # The suite's fixture calls wyl_fact_artifact_namespace_open, which the
  # Windows arm still answers WYRELOG_E_POLICY unconditionally, so every
  # case would fail in the constructor. Keep building the target there --
  # that is what proves the port compiles -- but only run it where the
  # authority it exercises is implemented.
  #
  # That is not the only thing standing between this suite and Windows.
  # ProvisionedPairFixture builds stage_path from the stage basename that
  # wyl_fact_graph_stage_publish_with_evidence then renames away, so the
  # cases that stat or unlink it are asserting against a name Windows does
  # not keep. Whoever implements the namespace arm has that to fix too (#816).
  if host_machine.system() != 'windows'
    test('secure-duckdb-filesystem', test_secure_duckdb_filesystem,
      timeout : 120,
    )
  endif
  test_fact_provisioning_run = executable(
    'test-fact-provisioning-run',
    'test-fact-provisioning-run.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args,
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, sqlite_dep, duckdb_dep]
      + fact_test_support_deps,
  )
  # Linux asserts the retained hard-link pair; Darwin and Windows assert a
  # direct final bound to durable operation evidence.  The Windows row builds
  # and runs this suite only in the secure-bridge job, where the sibling
  # fact-store-provisioned suite measured 35.8 s, 39.2 s and 39.8 s (runs
  # 38377408579, 38400846255 and 38355808772); 60 s would leave this suite
  # under 1.5x headroom even before its five Windows recovery cases, each a
  # further provisioning, so Windows gets 180 s.  The Windows
  # timeout-boundary guard (tests/test-windows-ci-timeout-boundary.py) does
  # not cover this suite; a measured ceiling can be added there later.
  fact_provisioning_run_timeout = 60
  if host_machine.system() == 'darwin'
    fact_provisioning_run_timeout = 300
  elif host_machine.system() == 'windows'
    fact_provisioning_run_timeout = 180
  endif
  test('fact-provisioning-run', test_fact_provisioning_run,
    timeout : fact_provisioning_run_timeout,
  )
  test_fact_store_provisioned = executable(
    'test-fact-store-provisioned',
    'test-fact-store-provisioned.c',
    'fact-test-support.c',
    c_args : fact_test_support_c_args + ['-DWYL_HAS_SECURE_DUCKDB_BRIDGE'],
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, sqlite_dep, duckdb_dep]
      + fact_test_support_deps,
  )
  # The Windows secure-bridge suite provisions a fresh store in its quota
  # and metadata cases. CI run 46141918645 passed 65 cases before the
  # 180-second limit interrupted the remaining cases. Allow bounded
  # headroom for the full suite on hosted Windows runners.
  fact_store_provisioned_timeout = 60
  if host_machine.system() == 'darwin'
    fact_store_provisioned_timeout = 300
  elif host_machine.system() == 'windows'
    fact_store_provisioned_timeout = 300
  endif
  test('fact-store-provisioned', test_fact_store_provisioned,
    timeout : fact_store_provisioned_timeout,
  )

  if host_machine.system() != 'windows'
    test_fact_store_forget_transaction_provision_helper = executable(
      'test-fact-store-forget-transaction-provision-helper',
      'test-fact-store-forget-transaction-provision-helper.c',
      'fact-test-support.c',
      c_args : fact_test_support_c_args,
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_dep, sqlite_dep, duckdb_dep]
        + fact_test_support_deps,
    )

    test_fact_store_forget_transaction_provisioned = executable(
      'test-fact-store-forget-transaction-provisioned',
      'test-fact-store-forget-transaction-provisioned.c',
      c_args : ['-DWYL_HAS_SECURE_DUCKDB_BRIDGE', '-DWYL_TEST_HANDLE_SEAMS'],
      include_directories : include_directories('../wyrelog'),
      dependencies : [wyrelog_handle_test_seams_dep, sqlite_dep, duckdb_dep],
    )
    # Exercise the real policy-backed open path on both retained-pair Linux and
    # evidence-backed direct-final Darwin.
    if host_machine.system() != 'windows'
      test('fact-store-forget-transaction-provisioned',
        test_fact_store_forget_transaction_provisioned,
        args : [test_fact_store_forget_transaction_provision_helper.full_path()],
        depends : test_fact_store_forget_transaction_provision_helper,
        timeout : host_machine.system() == 'darwin' ? 300 : 60,
      )
    endif
  endif
  test_duckdb_after_walstart = executable(
    'test-duckdb-after-walstart',
    'test-secure-duckdb-recording-filesystem.cc',
    cpp_args : ['-DWYL_DUCKDB_SOURCE_BUILD=1'],
    dependencies : [glib_dep, gio_dep, duckdb_test_seam_dep],
    override_options : ['cpp_std=c++17'],
    build_by_default : false,
  )
  test('duckdb-after-walstart-no-wal', test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/after-wal-start-no-wal',
    ],
    timeout : 30,
  )
  test('duckdb-after-walstart-rendezvous', test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/after-wal-start-rendezvous',
    ],
    timeout : 30,
  )
  test('duckdb-valid-commit-failure', test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/valid-commit-failure',
    ],
    timeout : 30,
  )
  test('duckdb-valid-rollback-failure', test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/valid-rollback-failure',
    ],
    timeout : 30,
  )
  test('duckdb-fixed-wal-successful-checkpoint',
    test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/concurrent-checkpoint-move',
    ],
    timeout : 30,
  )
  test('duckdb-fixed-wal-pre-move-abort-reopen',
    test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/completed-checkpoint-recovery-move',
    ],
    timeout : 30,
  )
  test('duckdb-fixed-wal-interrupted-recovery',
    test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/incomplete-checkpoint-recovery-move',
    ],
    timeout : 30,
  )
  # #1518: read-only attaches of a WAL ending in an interrupted or completed
  # checkpoint marker probe and replay the checkpoint WAL.
  test('duckdb-fixed-wal-read-only-interrupted',
    test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/read-only-interrupted-checkpoint',
    ],
    timeout : 30,
  )
  test('duckdb-fixed-wal-read-only-completed',
    test_duckdb_after_walstart,
    args : [
      '-p',
      '/secure-duckdb-bridge/recording-filesystem/read-only-completed-checkpoint',
    ],
    timeout : 30,
  )
endif

test_policy_store_toctou = executable('test-policy-store-toctou',
  'test-policy-store-toctou.c',
  dependencies : [wyrelog_dep, sqlite_dep, sodium_dep],
)

test('policy-store-toctou', test_policy_store_toctou, timeout : 60)

test_policy_store_lease = executable('test-policy-store-lease',
  'test-policy-store-lease.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, glib_dep, gio_dep, sqlite_dep],
)

test('policy-store-lease', test_policy_store_lease,
  env : subprocess_test_env,
  timeout : 60,
)

test_policy_store_totp = executable('test-policy-store-totp',
  'test-policy-store-totp.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [wyrelog_dep, sqlite_dep],
)

test('policy-store-totp', test_policy_store_totp)

test_daemon_mfa_validator = executable('test-daemon-mfa-validator',
  'test-daemon-mfa-validator.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sqlite_dep, sodium_dep],
)

test('daemon-mfa-validator', test_daemon_mfa_validator,
  timeout : 120)

# #746: seam-enabled coverage for the MFA lockout / auto-unlock publication
# path. Links the full-source test-seams archive so the test can observe the
# rebuilt engine projection, inspect pair readiness/poison, and inject a
# deterministic post-commit rebuild fault. The always-on daemon-mfa-validator
# target above stays free of WYL_TEST_HANDLE_SEAMS.
test_daemon_mfa_validator_seams = executable('test-daemon-mfa-validator-seams',
  'test-daemon-mfa-validator-seams.c',
  c_args : [
    '-DWYL_TEST_HANDLE_SEAMS',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, sqlite_dep,
    sodium_dep],
)

test('daemon-mfa-validator-seams', test_daemon_mfa_validator_seams,
  timeout : 120)

# #751: shared-handle multi-threaded barrier race proving exactly-once TOTP
# proof consumption + MFA_OK publication under N concurrent same-step requests.
test_daemon_mfa_validator_race = executable('test-daemon-mfa-validator-race',
  'test-daemon-mfa-validator-race.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sqlite_dep, sodium_dep, dependency('threads')],
)

test('daemon-mfa-validator-race', test_daemon_mfa_validator_race,
  timeout : 120)

test_daemon_options = executable('test-daemon-options',
  'test-daemon-options.c',
  '../wyrelog/daemon/options.c',
  c_args : [
    # Elide `static` on conf_file_open_safely so the test binary can
    # link the gate directly. Production builds keep it file-local.
    '-DWYL_OPTIONS_TEST_INTERNAL=',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, glib_dep, sodium_dep],
)

test('daemon-options', test_daemon_options)

test_dl_static = executable('test-dl-static',
  'test-dl-static.c',
  dependencies : [wyrelog_dep],
)

test('dl-static', test_dl_static)

test_log = executable('test-log',
  'test-log.c',
  dependencies : [wyrelog_dep],
)

test('log', test_log)

# Compile with ceiling=WARN (2) to verify disabled levels do not
# evaluate their arguments and CRITICAL still bypasses the ceiling.
test_log_ceiling = executable('test-log-ceiling',
  'test-log-ceiling.c',
  c_args : ['-DWYL_LOG_MAX_LEVEL=2'],
  dependencies : [wyrelog_dep],
)

test('log-ceiling', test_log_ceiling)

fsm_principal_dl_path = join_paths(
  meson.project_source_root(),
  'templates', 'access', 'fsm', 'principal.dl',
)

test_fsm_principal = executable('test-fsm-principal',
  'test-fsm-principal.c',
  c_args : [
    '-DWYL_TEST_FSM_PRINCIPAL_DL_PATH="' + fsm_principal_dl_path + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('fsm-principal', test_fsm_principal)

fsm_session_dl_path = join_paths(
  meson.project_source_root(),
  'templates', 'access', 'fsm', 'session.dl',
)

test_fsm_session = executable('test-fsm-session',
  'test-fsm-session.c',
  c_args : [
    '-DWYL_TEST_FSM_SESSION_DL_PATH="' + fsm_session_dl_path + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('fsm-session', test_fsm_session)

test_guard_expr = executable('test-guard-expr',
  'test-guard-expr.c',
  dependencies : [wyrelog_dep],
)

test('guard-expr', test_guard_expr)

fsm_permission_scope_dl_path = join_paths(
  meson.project_source_root(),
  'templates', 'access', 'fsm', 'permission_scope.dl',
)

test_fsm_permission_scope = executable('test-fsm-permission-scope',
  'test-fsm-permission-scope.c',
  c_args : [
    '-DWYL_TEST_FSM_PERMISSION_SCOPE_DL_PATH="' + fsm_permission_scope_dl_path + '"',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep],
)

test('fsm-permission-scope', test_fsm_permission_scope)

access_decision_dl_path = join_paths(
  meson.project_source_root(),
  'templates', 'access', 'lobac', 'decision.dl',
)
access_decision_legacy_dl_path = join_paths(
  meson.project_source_root(),
  'templates', 'access', 'decision.dl',
)

test_access_decision = executable('test-access-decision',
  'test-access-decision.c',
  c_args : [
    '-DWYL_TEST_ACCESS_DECISION_DL_PATH="' + access_decision_dl_path + '"',
    '-DWYL_TEST_ACCESS_DECISION_LEGACY_DL_PATH="' + access_decision_legacy_dl_path + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('access-decision', test_access_decision)

test_service_decision_authority = executable('test-service-decision-authority',
  'test-service-decision-authority.c',
  c_args : [
    '-DWYL_TEST_HANDLE_SEAMS',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep],
)

test('service-decision-authority', test_service_decision_authority,
  # Windows run 40195755811 finished all 13 cases and exited 0, but Meson
  # recorded 60.49 s against 60 s. Keep a bounded 2x budget on Windows.
  timeout : host_machine.system() == 'windows' ? 120 : 60,
)

test_template_tree = executable('test-template-tree',
  'test-template-tree.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('template-tree', test_template_tree)

test_decision_latency = executable('test-decision-latency',
  'test-decision-latency.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep, wirelog_dep],
)

test('decision-latency', test_decision_latency,
  timeout : 60,
)

test_hardening_fuzz = executable('test-hardening-fuzz',
  'test-hardening-fuzz.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep, wirelog_dep],
)

hardening_fuzz_env = environment()
hardening_fuzz_env.set('WYL_FUZZ_ARTIFACT_DIR',
  meson.current_build_dir() / 'hardening-fuzz-artifacts',
)

test('hardening-fuzz', test_hardening_fuzz,
  env : hardening_fuzz_env,
  timeout : 60,
)

test_fsm_bisim = executable('test-fsm-bisim',
  'test-fsm-bisim.c',
  c_args : [
    '-DWYL_TEST_FSM_PRINCIPAL_DL_PATH="' + fsm_principal_dl_path + '"',
    '-DWYL_TEST_FSM_SESSION_DL_PATH="' + fsm_session_dl_path + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('fsm-bisim', test_fsm_bisim)

test_events = executable('test-events',
  'test-events.c',
  dependencies : [wyrelog_dep],
)

test('events', test_events)

test_keyprovider_dev = executable('test-keyprovider-dev',
  'test-keyprovider-dev.c',
  dependencies : [wyrelog_dep],
)

test('keyprovider-dev', test_keyprovider_dev)

test_keyprovider_file = executable('test-keyprovider-file',
  'test-keyprovider-file.c',
  dependencies : [wyrelog_dep],
)

test('keyprovider-file', test_keyprovider_file)

test_id = executable('test-id',
  'test-id.c',
  dependencies : [wyrelog_dep, libchronoid_dep],
)

test('id', test_id)

test_audit_event = executable('test-audit-event',
  'test-audit-event.c',
  dependencies : [wyrelog_dep],
)

test('audit-event', test_audit_event)

test_jwt = executable('test-jwt',
  'test-jwt.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [service_session_private_dep, sodium_dep],
)

test('jwt', test_jwt)

test_totp = executable('test-totp',
  'test-totp.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep],
)

test('totp', test_totp)

test_service_credential = executable('test-service-credential',
  'test-service-credential.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep],
)

test('service-credential', test_service_credential)

test_daemon_auth_registry = executable('test-daemon-auth-registry',
  'test-daemon-auth-registry.c',
  '../wyrelog/daemon/auth-registry-private.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  c_args : ['-DWYL_AUTH_REGISTRY_TESTING'],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep, libchronoid_dep],
)

test('daemon-auth-registry', test_daemon_auth_registry)

test('service-auth-registry-capability-boundary', python3,
  args : [meson.current_source_dir() /
    'test-service-auth-registry-capability-boundary.py'],
)

test('retirement-replay-boundary', python3,
  args : [meson.current_source_dir() /
    'test-retirement-replay-boundary.py'],
)

test_service_auth_coordination = executable('test-service-auth-coordination',
  'test-service-auth-coordination.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sqlite_dep],
)

test('service-auth-coordination', test_service_auth_coordination,
  is_parallel : host_machine.system() != 'windows',
  # Run 40195755811 hit 30 s during ASan repeats near all 54 cases; a local
  # ASan+UBSan repeat completed all five processes in 33.22-34.78 s.
  # Keep the ordinary deadline and give only address-instrumented builds
  # room for the same cases and process cleanup, without reducing concurrency.
  timeout : get_option('b_sanitize').contains('address') ? 60 : 30,
)

test_session_liveness_race = executable('test-session-liveness-race',
  'test-session-liveness-race.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wirelog_dep, service_session_private_dep],
)

test('session-liveness-race', test_session_liveness_race,
  timeout : 60,
)

test_service_exchange_intention_store = executable(
  'test-service-exchange-intention-store',
  'test-service-exchange-intention-store.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sqlite_dep],
)

test('service-exchange-intention-store', test_service_exchange_intention_store,
  is_parallel : host_machine.system() != 'windows',
  timeout : 120,
)

test('service-exchange-shadow-boundary', python3,
  args : [
    meson.current_source_dir() / 'test-service-exchange-shadow-boundary.py',
    meson.project_source_root() / 'wyrelog' / 'policy' / 'store.c',
  ],
)

test_policy_service_namespace = executable('test-policy-service-namespace',
  'test-policy-service-namespace.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('policy-service-namespace', test_policy_service_namespace)

test_service_principal_domain = executable('test-service-principal-domain',
  [
    'test-service-principal-domain.c',
    '../wyrelog/daemon/auth-registry-private.c',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  c_args : [
    '-DWYL_AUTH_REGISTRY_TESTING',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('service-principal-domain', test_service_principal_domain,
  is_parallel : host_machine.system() != 'windows',
)

test_service_credential_domain_c_args = []
test_service_credential_domain_deps = [wyrelog_dep, sodium_dep, sqlite_dep]
service_exchange_audit_private_source = files(
  '../wyrelog/auth/service-exchange-audit-private.c',
)

# Non-installed companion for focused tests of hidden policy authority cores.
# It is needed in every feature configuration because remediation stays private
# to libwyrelog's dynamic symbol table.  Audit-enabled builds additionally link
# the one service-exchange private compilation context below, avoiding a second
# compilation of its audit codec in that configuration.
test_policy_store_private_companion_sources = files(
  '../wyrelog/policy/store.c',
  '../wyrelog/auth/service-credential-domain.c',
  '../wyrelog/auth/service-credential-handoff-delivery-private.c',
  '../wyrelog/auth/service-credential-operation-coordinator-auth-private.c',
  '../wyrelog/auth/service-credential-operation-coordinator-proof-private.c',
  '../wyrelog/auth/service-credential-operation-coordinator-cancel-private.c',
  '../wyrelog/auth/service-credential-operation-coordinator-retirement-private.c',
)
if not get_option('enable_audit').allowed()
  # The policy store uses the feature-independent audit codec even when the
  # service-exchange audit subsystem is disabled. Supply its implementation
  # here because service_exchange_private_dep does not exist.
  test_policy_store_private_companion_sources += \
    service_exchange_audit_private_source
endif

test_policy_store_private_companion = static_library(
  'test-policy-store-private-companion',
  test_policy_store_private_companion_sources,
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : wyrelog_deps,
  c_args : wyrelog_c_args,
  install : false,
  build_by_default : false,
)
test_service_credential_domain_link_with = [
  test_policy_store_private_companion,
]

if get_option('enable_audit').allowed()
  test_service_credential_domain_c_args += \
    '-DWYL_TEST_HAS_HANDOFF_MAINTENANCE_CORE'
  test_service_credential_domain_c_args += \
    '-DWYL_TEST_HAS_HANDOFF_CANCELLATION'
  test_service_credential_domain_deps += service_exchange_private_dep
endif
test_service_credential_domain_c_args += '-DWYL_AUTH_REGISTRY_TESTING'

test_service_credential_domain = executable('test-service-credential-domain',
  [
    'test-service-credential-domain.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
    '../wyrelog/daemon/auth-registry-private.c',
  ],
  c_args : test_service_credential_domain_c_args,
  link_with : test_service_credential_domain_link_with,
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : test_service_credential_domain_deps,
)

service_credential_domain_timeout = 180

test('service-credential-domain', test_service_credential_domain,
  is_parallel : host_machine.system() != 'windows',
  timeout : service_credential_domain_timeout,
)

test_service_credential_operation_fence = executable('test-service-credential-operation-fence',
  [
    'test-service-credential-operation-fence.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  c_args : ['-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS'],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

service_credential_operation_fence_timeout = 30
if host_machine.system() == 'windows'
  service_credential_operation_fence_timeout = 180
endif

test('service-credential-operation-fence', test_service_credential_operation_fence,
  is_parallel : host_machine.system() != 'windows',
  timeout : service_credential_operation_fence_timeout,
)

test_service_credential_operation_journal_codec = executable('test-service-credential-operation-journal-codec',
  'test-service-credential-operation-journal-codec.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('service-credential-operation-journal-codec',
  test_service_credential_operation_journal_codec)

test_service_credential_operation_coordinator = executable('test-service-credential-operation-coordinator',
  'test-service-credential-operation-coordinator.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)
test('service-credential-operation-coordinator', test_service_credential_operation_coordinator)
test_service_credential_operation_coordinator_journal = executable('test-service-credential-operation-coordinator-journal',
  [
    'test-service-credential-operation-coordinator-journal.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  c_args : ['-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS'],
  dependencies : [wyrelog_dep, sodium_dep],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')])
test('service-credential-operation-coordinator-journal', test_service_credential_operation_coordinator_journal)

test_service_credential_operation_coordinator_retirement = executable(
  'test-service-credential-operation-coordinator-retirement',
  [
    'test-service-credential-operation-coordinator-retirement.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  c_args : ['-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS'],
  link_with : test_policy_store_private_companion,
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : test_service_credential_domain_deps,
)

test('service-credential-operation-coordinator-retirement',
  test_service_credential_operation_coordinator_retirement,
  is_parallel : host_machine.system() != 'windows',
  timeout : 180,
)

test_service_credential_operation_coordinator_execute_c_args = [
  '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  '-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS',
]
test_service_credential_operation_coordinator_execute_deps = [
  wyrelog_dep,
  sodium_dep,
  sqlite_dep,
]
if get_option('enable_audit').allowed()
  test_service_credential_operation_coordinator_execute_c_args += '-DWYL_HAS_AUDIT'
  test_service_credential_operation_coordinator_execute_deps += [
    duckdb_dep,
    service_exchange_private_dep,
  ]
endif

test_service_credential_operation_coordinator_execute = executable('test-service-credential-operation-coordinator-execute',
  [
    'test-service-credential-operation-coordinator-execute.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  link_with : test_policy_store_private_companion,
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : test_service_credential_operation_coordinator_execute_deps,
  c_args : test_service_credential_operation_coordinator_execute_c_args,
)

service_credential_operation_coordinator_execute_timeout = 180

test('service-credential-operation-coordinator-execute',
  test_service_credential_operation_coordinator_execute,
  is_parallel : host_machine.system() != 'windows',
  timeout : service_credential_operation_coordinator_execute_timeout,
)

test_service_credential_operation_coordinator_handoff = executable('test-service-credential-operation-coordinator-handoff',
  [
    'test-service-credential-operation-coordinator-handoff.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  link_with : test_policy_store_private_companion,
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : test_service_credential_operation_coordinator_execute_deps,
  c_args : test_service_credential_operation_coordinator_execute_c_args,
)

test('service-credential-operation-coordinator-handoff',
  test_service_credential_operation_coordinator_handoff,
  is_parallel : host_machine.system() != 'windows',
  timeout : service_credential_operation_coordinator_execute_timeout,
)

# The real-publication case stamps the fixture's publication root with a
# protected owner-only DACL on Windows, which needs the advapi32 security APIs.
test_daemon_service_credential_handoff_deps = (
  test_service_credential_operation_coordinator_execute_deps
  + [publication_private_dep])
if host_machine.system() == 'windows'
  test_daemon_service_credential_handoff_deps += advapi32_dep
endif
test_daemon_service_credential_handoff = executable('test-daemon-service-credential-handoff',
  [
    'test-daemon-service-credential-handoff.c',
    '../wyrelog/daemon/service-credential-handoff-private.c',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog'),
    include_directories('../wyrelog/wyctl')],
  dependencies : test_daemon_service_credential_handoff_deps,
  c_args : test_service_credential_operation_coordinator_execute_c_args
    + ['-DWYL_TEST_DAEMON_HTTP'],
)

test('daemon-service-credential-handoff',
  test_daemon_service_credential_handoff,
  is_parallel : host_machine.system() != 'windows',
  timeout : service_credential_operation_coordinator_execute_timeout,
)

if get_option('enable_audit').allowed()
  test_service_credential_operation_coordinator_cancel = executable(
    'test-service-credential-operation-coordinator-cancel',
    [
      'test-service-credential-operation-coordinator-cancel.c',
      '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
      '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
      '../wyrelog/auth/service-credential-operation-storage-private.c',
      '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
    ],
    link_with : test_policy_store_private_companion,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_service_credential_domain_deps,
    c_args : test_service_credential_operation_coordinator_execute_c_args,
  )

  test('service-credential-operation-coordinator-cancel',
    test_service_credential_operation_coordinator_cancel,
    is_parallel : host_machine.system() != 'windows',
    timeout : service_credential_operation_coordinator_execute_timeout,
  )

  test_service_credential_operation_coordinator_remediate = executable(
    'test-service-credential-operation-coordinator-remediate',
    'test-service-credential-operation-coordinator-remediate.c',
    '../wyrelog/auth/service-credential-operation-coordinator-remediate-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
    link_with : test_policy_store_private_companion,
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : test_service_credential_domain_deps,
    c_args : test_service_credential_operation_coordinator_execute_c_args,
  )

  test('service-credential-operation-coordinator-remediate',
    test_service_credential_operation_coordinator_remediate,
    is_parallel : host_machine.system() != 'windows',
    timeout : service_credential_operation_coordinator_execute_timeout,
  )
endif

# The storage test fault hooks (#775) are compiled here and nowhere else. This
# target builds the two storage translation units itself and calls
# wyl_win_child_* directly, so arming a hook and running the operation under
# test both resolve to this target's own copy. Defining the macro as a
# per-target c_arg rather than a project argument means libwyrelog is never
# given it in any configuration, so a shipped library cannot contain the hooks
# at all -- two of which would otherwise be a call-arbitrary-function-pointer
# site inside the credential publication path.
test_service_credential_operation_storage = executable('test-service-credential-operation-storage',
  [
    'test-service-credential-operation-storage.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  c_args : ['-DWYL_ENABLE_SERVICE_CREDENTIAL_STORAGE_TEST_HOOKS'],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('service-credential-operation-storage', test_service_credential_operation_storage)

test_service_credential_operation_storage_enumerate = executable('test-service-credential-operation-storage-enumerate',
  [
    'test-service-credential-operation-storage-enumerate.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('service-credential-operation-storage-enumerate', test_service_credential_operation_storage_enumerate)

test_service_credential_operation_coordinator_status = executable('test-service-credential-operation-coordinator-status',
  [
    'test-service-credential-operation-coordinator-status.c',
    '../wyrelog/auth/service-credential-operation-coordinator-status-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-journal-private.c',
    '../wyrelog/auth/service-credential-operation-coordinator-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-private.c',
    '../wyrelog/auth/service-credential-operation-storage-windows-private.c',
  ],
  c_args : ['-DWYL_SERVICE_CREDENTIAL_OPERATION_TEST_FRIENDS'],
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('service-credential-operation-coordinator-status',
  test_service_credential_operation_coordinator_status,
  is_parallel : host_machine.system() != 'windows',
  timeout : 30,
)

# Production OS-dispatch publication backend vtable adapter. Kept outside the
# `build_client and host_machine.system() != 'windows'` guard on purpose: the
# wyctl publication tests are off on Windows (and the windows variant sits in an
# unreachable else-branch), so the daemon-facing adapter would otherwise have
# zero Windows coverage. The adapter selects the concrete backend per OS
# internally, so the same test drives the real backend on both platforms.
test_publication_backend_deps = [wyrelog_dep, sodium_dep,
  publication_private_dep]
if host_machine.system() == 'windows'
  test_publication_backend_deps += advapi32_dep
endif
test_publication_backend = executable('test-publication-backend',
  'test-publication-backend.c',
  include_directories : [include_directories('../wyrelog'),
    include_directories('../wyrelog/wyctl')],
  dependencies : test_publication_backend_deps,
)

test('publication-backend', test_publication_backend)

test_policy_store_service_cvk = executable('test-policy-store-service-cvk',
  'test-policy-store-service-cvk.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
)

test('policy-store-service-cvk', test_policy_store_service_cvk,
  timeout : 120,
)

test_policy_store_data_credential = executable(
  'test-policy-store-data-credential',
  'test-policy-store-data-credential.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep, sodium_dep, sqlite_dep],
  c_args : [
    '-DWYL_TEST_SOURCE_ROOT="' + meson.project_source_root() + '"',
  ],
)

test('policy-store-data-credential', test_policy_store_data_credential,
  timeout : 120,
)

test_handle_id = executable('test-handle-id',
  'test-handle-id.c',
  dependencies : [wyrelog_dep],
)

test('handle-id', test_handle_id)

test_handle_engine_pair = executable('test-handle-engine-pair',
  'test-handle-engine-pair.c',
  c_args : [
    '-DWYL_TEST_HANDLE_SEAMS',
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, sqlite_dep],
)

test('handle-engine-pair', test_handle_engine_pair,
  timeout : 120,
)

test_lobac_partial_delta = executable('test-lobac-partial-delta',
  'test-lobac-partial-delta.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep],
)

test('lobac-partial-delta', test_lobac_partial_delta)

test_session_id = executable('test-session-id',
  'test-session-id.c',
  dependencies : [wyrelog_dep],
)

test('session-id', test_session_id)

test_service_session_metadata = executable('test-service-session-metadata',
  'test-service-session-metadata.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : [service_session_private_dep],
)

test('service-session-metadata', test_service_session_metadata)

test_service_exchange_audit_codec_sources = files(
  'test-service-exchange-audit-codec.c',
)
test_service_exchange_audit_codec_deps = [
  wyrelog_dep,
  sodium_dep,
  libchronoid_dep,
]
if get_option('enable_audit').allowed()
  test_service_exchange_audit_codec_deps += service_exchange_private_dep
else
  test_service_exchange_audit_codec_sources += \
    service_exchange_audit_private_source
endif
test_service_exchange_audit_codec = executable(
  'test-service-exchange-audit-codec',
  test_service_exchange_audit_codec_sources,
  include_directories : include_directories('../wyrelog'),
  dependencies : test_service_exchange_audit_codec_deps,
)

test('service-exchange-audit-codec', test_service_exchange_audit_codec)

test('service-exchange-audit-vectors', python3,
  args : files('test-service-exchange-audit-vectors.py'),
)

check_service_exchange_audit_exports = find_program(
  '../tools/check-service-exchange-audit-exports.py',
)

test('check-service-exchange-audit-exports',
  check_service_exchange_audit_exports,
  args : libwyrelog.full_path(),
  depends : libwyrelog,
)

test('check-service-exchange-audit-private-header', python3,
  args : [
    files('test-private-header-not-installed.py'),
    meson.project_build_root(),
    'service-exchange-audit-private.h',
  ],
)

test('check-service-exchange-private-header', python3,
  args : [
    files('test-private-header-not-installed.py'),
    meson.project_build_root(),
    'service-exchange-private.h',
  ],
)

test('check-service-exchange-limiter-private-header', python3,
  args : [
    files('test-private-header-not-installed.py'),
    meson.project_build_root(),
    'service-exchange-limiter-private.h',
  ],
)

test_service_exchange_private_root_include = executable(
  'test-service-exchange-private-root-include',
  'test-service-exchange-private-root-include.c',
  dependencies : [wyrelog_dep],
)

test('service-exchange-private-root-include',
  test_service_exchange_private_root_include)

test('service-exchange-private-root-boundary', python3,
  args : [
    meson.current_source_dir() / 'test-service-exchange-private-root-boundary.py',
    meson.project_source_root() / 'wyrelog' / 'auth' /
      'service-exchange-audit-private.h',
    meson.current_source_dir() / 'meson.build',
  ],
)

test('human-refresh-single-flight-boundary', python3,
  args : [
    files('test-human-refresh-single-flight-boundary.py'),
    meson.project_source_root() / 'wyrelog' / 'daemon' / 'http.c',
    meson.project_source_root() / 'tests' / 'test-daemon-http-decide.c',
  ],
)

check_service_session_private_boundary = find_program(
  '../tools/check-service-session-private-boundary.py',
)
service_session_boundary_cc = meson.get_compiler('c').cmd_array()
service_session_boundary_cc_id = meson.get_compiler('c').get_id()
# The boundary checker invokes the compiler directly for preprocessing.  When
# Meson records an sccache launcher, strip only that wrapper so clang-cl sees
# its normal -E invocation; the build itself remains fully cache-backed.
if service_session_boundary_cc.length() > 1 \
    and service_session_boundary_cc[0].to_lower().contains('cache')
  service_session_boundary_cc = [service_session_boundary_cc[1]]
endif

service_session_boundary_args = [meson.project_source_root(), '--compiler-id',
  service_session_boundary_cc_id, '--build-root', meson.project_build_root()]
if get_option('enable_audit').disabled()
  service_session_boundary_args += [
    '--allow-uncompiled-owner',
    'wyrelog/auth/service-exchange-private.c',
    '--allow-uncompiled-owner',
    'tests/test-service-exchange-private.c',
  ]
endif

test('check-service-session-private-boundary',
  check_service_session_private_boundary,
  args : service_session_boundary_args + ['--'] + service_session_boundary_cc,
  # Full semantic preprocessing follows every configured TU and can vary
  # substantially with compiler/system-header performance on shared runners.
  is_parallel : false,
  timeout : 1500,
)

check_service_session_private_boundary_self_test = find_program(
  'test-service-session-private-boundary.py',
)

test('check-service-session-private-boundary-self-test',
  check_service_session_private_boundary_self_test,
  args : [check_service_session_private_boundary.full_path(), '--',
    service_session_boundary_cc_id] + service_session_boundary_cc,
  is_parallel : false,
  timeout : 120,
)

check_service_session_private_exports = find_program(
  '../tools/check-service-session-private-exports.py',
)

test('check-service-session-private-exports',
  check_service_session_private_exports,
  args : ['--must-not-contain-family', libwyrelog.full_path()],
  depends : libwyrelog,
)

test('check-service-session-private-companion-symbols',
  check_service_session_private_exports,
  args : ['--must-contain', service_session_private_lib.full_path()],
  depends : service_session_private_lib,
)

test('check-service-session-private-exports-self-test',
  check_service_session_private_exports,
  args : ['--self-test'],
)

check_service_handoff_delivery_boundary = find_program(
  '../tools/check-service-handoff-delivery-boundary.py',
)

test('check-service-handoff-delivery-boundary',
  check_service_handoff_delivery_boundary,
  args : [meson.project_source_root(), libwyrelog.full_path()],
  depends : libwyrelog,
)

test('check-service-handoff-delivery-boundary-self-test',
  check_service_handoff_delivery_boundary,
  args : ['--self-test'],
)

check_wyctl_operation_delegation = find_program(
  '../tools/check-wyctl-operation-delegation.py',
)

test('check-wyctl-operation-delegation',
  check_wyctl_operation_delegation,
  args : [meson.project_source_root() / 'wyrelog' / 'wyctl' / 'wyctl.c'],
)

test('check-wyctl-operation-delegation-self-test',
  check_wyctl_operation_delegation,
  args : ['--self-test'],
)

check_wyctl_option_ownership = find_program(
  '../tools/check-wyctl-option-ownership.py',
)

test('check-wyctl-option-ownership',
  check_wyctl_option_ownership,
  args : [meson.project_source_root() / 'wyrelog' / 'wyctl' / 'wyctl.c'],
)

test('check-wyctl-option-ownership-self-test',
  check_wyctl_option_ownership,
  args : ['--self-test'],
)

check_wyctl_route_coverage = find_program(
  '../tools/check-wyctl-route-coverage.py',
)

wyctl_route_coverage_args = [meson.project_source_root()]
# The behavioral probes use POSIX owner-only token files and run wyctl
# directly. Keep the route inventory check on every build.
if build_client and not meson.is_cross_build() and host_machine.system() != 'windows'
  wyctl_route_coverage_args += ['--wyctl', wyctl_exe]
endif

test('check-wyctl-route-coverage',
  check_wyctl_route_coverage,
  args : wyctl_route_coverage_args,
  timeout : 60,
)

test('check-wyctl-route-coverage-self-test',
  check_wyctl_route_coverage,
  args : ['--self-test'] + wyctl_route_coverage_args,
  timeout : 60,
)

check_service_credential_escrow_issuer = find_program(
  '../tools/check-service-credential-escrow-issuer.py',
)

test('check-service-credential-escrow-issuer',
  check_service_credential_escrow_issuer,
  args : [meson.project_source_root()],
)

test('check-service-credential-escrow-issuer-self-test',
  check_service_credential_escrow_issuer,
  args : ['--self-test'],
)

test_login_req = executable('test-login-req',
  'test-login-req.c',
  dependencies : [wyrelog_dep],
)

test('login-req', test_login_req)

test_session_username_c_args = [
  '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  # The two session-username variants share one source file with one
  # main() per variant; helpers irrelevant to the active variant remain
  # defined to keep the source readable.
  '-Wno-unused-function',
]

test_session_username = executable('test-session-username',
  'test-session-username.c',
  c_args : test_session_username_c_args,
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep,
    service_session_private_dep],
)

test('session-username', test_session_username,
  timeout : 60,
)

test_session_username_lifecycle = executable('test-session-username-lifecycle',
  'test-session-username.c',
  c_args : test_session_username_c_args + '-DWYL_TEST_VARIANT_LIFECYCLE',
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep,
    service_session_private_dep],
)

session_username_lifecycle_progress_env = environment()
session_username_lifecycle_progress_env.set(
  'WYL_TEST_SESSION_USERNAME_LIFECYCLE_PROGRESS', '1')

test('session-username-lifecycle', test_session_username_lifecycle,
  env : session_username_lifecycle_progress_env,
  timeout : 60,
)

check_session_username_lifecycle = find_program(
  '../tools/check-session-username-lifecycle.py',
)

test('check-session-username-lifecycle-self-test',
  check_session_username_lifecycle,
  args : ['--self-test'],
  env : python_strict_encoding_env,
)

test_decide_req = executable('test-decide-req',
  'test-decide-req.c',
  dependencies : [wyrelog_dep],
)

test('decide-req', test_decide_req)

test_decide_resp = executable('test-decide-resp',
  'test-decide-resp.c',
  dependencies : [wyrelog_dep],
)

test('decide-resp', test_decide_resp)

test_grant_req = executable('test-grant-req',
  'test-grant-req.c',
  dependencies : [wyrelog_dep],
)

test('grant-req', test_grant_req)

test_revoke_req = executable('test-revoke-req',
  'test-revoke-req.c',
  dependencies : [wyrelog_dep],
)

test('revoke-req', test_revoke_req)

test_decide_c_args = [
  '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
]
if get_option('enable_audit').allowed()
  test_decide_c_args += '-DWYL_HAS_AUDIT'
endif

test_decide = executable('test-decide',
  'test-decide.c',
  c_args : test_decide_c_args,
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, sqlite_dep]
      + (get_option('enable_audit').allowed()
      ? [duckdb_dep]
      : []),
)

test('decide', test_decide,
  timeout : 90,
)

test_perm = executable('test-perm',
  'test-perm.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep],
)

test('perm', test_perm)

test_session_logout = executable('test-session-logout',
  'test-session-logout.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('session-logout', test_session_logout)

test_session_registry = executable('test-session-registry',
  'test-session-registry.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep],
)

test('session-registry', test_session_registry)

test_break_glass_vocab = executable('test-break-glass-vocab',
  'test-break-glass-vocab.c',
  include_directories : [wyrelog_inc, include_directories('../wyrelog')],
  dependencies : [wyrelog_dep],
)

test('break-glass-vocab', test_break_glass_vocab)

test_break_glass_arm_c_args = [
  '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
]
if get_option('enable_break_glass')
  test_break_glass_arm_c_args += '-DWYL_HAS_BREAK_GLASS'
endif

test_break_glass_arm = executable('test-break-glass-arm',
  'test-break-glass-arm.c',
  c_args : test_break_glass_arm_c_args,
  dependencies : [wyrelog_dep],
)

test('break-glass-arm', test_break_glass_arm)

if get_option('enable_break_glass') and get_option('enable_audit').allowed()
  test_break_glass_decide = executable('test-break-glass-decide',
    'test-break-glass-decide.c',
    c_args : [
      '-DWYL_HAS_BREAK_GLASS',
      '-DWYL_HAS_AUDIT',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, duckdb_dep],
  )

  test('break-glass-decide', test_break_glass_decide)
endif

# NOTE: WYL_TEST_TEMPLATE_DIR points at the in-tree source layout
# only. The installed layout (${datadir}/wyrelog/access) — produced
# by install_subdir at the top-level meson.build — is not
# exercised by these tests. Validation of the installed layout is
# tracked as packaging-CI follow-up rather than unit-test concern.
test_engine_c_args = [
  '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
]
if get_option('require_template_manifest')
  test_engine_c_args += '-DWYL_REQUIRE_TEMPLATE_MANIFEST'
endif

test_engine = executable('test-engine',
  'test-engine.c',
  c_args : test_engine_c_args,
  dependencies : [wyrelog_dep, wirelog_dep],
)

test('engine', test_engine)

# Direct engine qualification deliberately bypasses rule-pack admission.
test_engine_recursion = executable('test-engine-recursion',
  'test-engine-recursion.c',
  dependencies : [wyrelog_dep, wirelog_dep],
)
test('engine-recursion', test_engine_recursion, timeout : 120)

test_engine_intern = executable('test-engine-intern',
  'test-engine-intern.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
  ],
  dependencies : [wyrelog_dep, wirelog_dep],
)

test('engine-intern', test_engine_intern)

test_engine_io = executable('test-engine-io',
  'test-engine-io.c',
  c_args : [
    '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'tests' / 'fixtures' / 'engine-io-templates' + '"',
  ],
  dependencies : [wyrelog_dep, wirelog_dep],
)

test('engine-io', test_engine_io)

check_private_headers = find_program(
  '../tools/check-private-headers-not-installed.sh',
)

test('check-private-headers-not-installed', check_private_headers)

check_public_headers = find_program(
  '../tools/check-public-headers-no-novelty-tokens.sh',
)

test('check-public-headers-no-novelty-tokens', check_public_headers)

test('check-sccache-fallback-workflows', python3,
  args : [meson.project_source_root() / 'tools' / 'check-sccache-fallback.py',
    meson.project_source_root()],
)

test('ci-hosted-runner-contract', python3,
  args : [files('test-ci-hosted-runner-contract.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env,
)

test('ci-hosted-runner-contract-self-test', python3,
  args : [files('test-ci-hosted-runner-contract.py'),
    '--self-test', meson.project_source_root()],
  env : python_strict_encoding_env,
)

test('ci-fact-store-compile-coverage', python3,
  args : [files('test-ci-fact-store-compile-coverage.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env,
)

test('ci-fact-store-compile-coverage-self-test', python3,
  args : [files('test-ci-fact-store-compile-coverage.py'),
    '--self-test', meson.project_source_root()],
  env : python_strict_encoding_env,
)

check_no_derived_fsm_replay = find_program(
  '../tools/check-no-derived-fsm-replay.sh',
)

test('check-no-derived-fsm-replay', check_no_derived_fsm_replay,
  args : [meson.project_source_root()],
)

check_no_daemon_policy_mutation_lock = find_program(
  '../tools/check-daemon-policy-write-authority.py',
)
daemon_guard_cc = meson.get_compiler('c').cmd_array()
daemon_guard_cc_id = meson.get_compiler('c').get_id()
daemon_guard_args = [meson.project_source_root()]
if build_client
  daemon_guard_args += ['--build-root', meson.project_build_root(),
    '--compiler-id', daemon_guard_cc_id]
else
  daemon_guard_args += ['--raw-only']
endif

test('check-no-daemon-policy-mutation-lock',
  check_no_daemon_policy_mutation_lock,
  args : daemon_guard_args,
)

bearer_resolver_structure_guard = find_program(
  '../tools/check-daemon-bearer-resolver-structure.py')
# A goto that skips a g_auto/g_autofree declaration leaves its cleanup armed
# over an indeterminate slot, and -Wjump-misses-init is in neither -Wall nor
# -Wextra.  The dangerous set is empty today, so this is enforced as an error
# with no backlog (#1054).  It prunes to translation units that actually
# contain a goto and a cleanup attribute, which is why it costs ~47s and not
# an hour.
jump_misses_init_guard = find_program('../tools/check-jump-misses-init.py')
test('jump-misses-init', jump_misses_init_guard,
  args : ['--build-root', meson.project_build_root()],
  timeout : 600,
)

test('check-daemon-bearer-resolver-structure',
  bearer_resolver_structure_guard,
  args : [meson.project_source_root() / 'wyrelog' / 'daemon' / 'http.c'],
  # 0.85s on the Windows fact job under the normal parallel suite, 0.70s on
  # Linux.  The deadline is set from the cost this test used to have, not the
  # cost it has: before #1080's fix it measured 27.01s to 31.26s on that same
  # job, so 15s is the largest value a reversion cannot pass.  It still
  # leaves 17x headroom over what the test costs today.
  timeout : 15,
)
test('check-daemon-bearer-resolver-structure-self-test', python3,
  args : [
    meson.current_source_dir() / 'test-daemon-bearer-resolver-structure.py',
    bearer_resolver_structure_guard.full_path(),
  ],
  # 5.01s on the Windows fact job under the normal parallel suite, 3.31s on
  # Linux; 45 of its 46 guard invocations are process startup over a small
  # source.  Set the same way as the deadline above: it measured 30.11s to
  # 34.29s on that job before the fix, so 20s cannot be reached by a
  # reversion, and still leaves 4x headroom.
  timeout : 20,
)

# The guard finds every definition it pins with function_span, and nothing
# else in the suite would notice if that lexer started answering differently:
# the self-test above asserts verdicts, which survive a span that is off by a
# few characters, and the run against the real http.c only notices a
# disagreement that lands on one of the 28 names it pins.  This holds it to
# the single pattern it replaced (#1080).  It runs both formulations over
# short generated sources only, so its cost does not track http.c: 0.36s on
# Linux, and under 1s on the Windows job, where meson's 30s default is hard
# because that job forbids a timeout multiplier.  No override, and no cost
# this deadline could usefully be set against.
test('daemon-bearer-resolver-span-equivalence', python3,
  args : [
    meson.current_source_dir() / 'test-daemon-bearer-resolver-span-equivalence.py',
  ],
)

service_auth_write_terminal_owners_guard = find_program(
  '../tools/check-service-auth-write-terminal-owners.py')
test('check-service-auth-write-terminal-owners',
  service_auth_write_terminal_owners_guard,
  args : [meson.project_source_root()],
)
test('check-service-auth-write-terminal-owners-self-test', python3,
  args : [
    meson.current_source_dir() / 'test-service-auth-write-terminal-owners.py',
    service_auth_write_terminal_owners_guard.full_path(),
  ],
)

bearer_resolver_export_guard = find_program(
  '../tools/check-daemon-bearer-resolver-exports.py')
bearer_resolver_object_format = 'elf'
if host_machine.system() == 'darwin'
  bearer_resolver_object_format = 'macho'
elif host_machine.system() == 'windows'
  bearer_resolver_object_format = 'pe'
endif
test('check-daemon-bearer-resolver-exports',
  bearer_resolver_export_guard,
  args : [bearer_resolver_object_format, wyrelogd_exe.full_path()],
  depends : wyrelogd_exe,
)
test('check-daemon-bearer-resolver-exports-self-test', python3,
  args : [
    meson.current_source_dir() / 'test-daemon-bearer-resolver-exports.py',
    bearer_resolver_export_guard.full_path(),
  ],
)

check_no_daemon_policy_mutation_lock_self_test = find_program(
  'test-daemon-policy-write-authority-guard.py',
)

if build_client
  test('check-no-daemon-policy-mutation-lock-self-test',
    check_no_daemon_policy_mutation_lock_self_test,
    args : [
      check_no_daemon_policy_mutation_lock.full_path(),
      meson.project_source_root(),
      '--build-root', meson.project_build_root(),
      '--compiler-id', daemon_guard_cc_id, '--',
    ] + daemon_guard_cc,
    timeout : 300,
  )
endif

check_supply_chain_pins = find_program(
  '../tools/check-supply-chain-pins.sh',
)

test('supply-chain-pins', check_supply_chain_pins,
  args : [meson.project_source_root()],
)

duckdb_source_overlay_archive = meson.project_source_root() / \
  'subprojects/packagecache/duckdb-v2.0.0.tar.gz'
test('duckdb-source-codegen-boundary', python3,
  args : [files('test-duckdb-source-codegen-boundary.py'),
    meson.project_source_root()])

# The committed build overlay must be exactly what the generator derives from
# the pinned source. Register even without the archive so missing source
# provenance fails explicitly instead of silently removing this check.
if get_option('duckdb_source') == 'subproject'
  test('duckdb-source-overlay', python3,
    args : [files('test-duckdb-source-overlay.py'),
      meson.project_source_root(), duckdb_source_overlay_archive],
    timeout : 120)
endif

duckdb_prepare_destroy_guard = find_program(
  '../tools/check-duckdb-prepare-destroy.py')
test('duckdb-prepare-destroy', duckdb_prepare_destroy_guard,
  args : [meson.project_source_root()])
test('duckdb-prepare-destroy-self-test', duckdb_prepare_destroy_guard,
  args : ['--self-test', meson.project_source_root()])

test('duckdb-after-walstart-boundary', python3,
  args : [files('test-duckdb-after-walstart-boundary.py'),
    meson.project_source_root()])

test('duckdb-transaction-control-boundary', python3,
  args : [files('test-duckdb-transaction-control-boundary.py'),
    meson.project_source_root()])

test('fact-schema-macro-consistency', python3,
  args : [files('test-fact-schema-macro-consistency.py'),
    meson.project_source_root()])

test('fact-store-forget-transaction-boundary', python3,
  args : [files('test-fact-store-forget-transaction-boundary.py'),
    meson.project_source_root()])

test('fact-store-forget-transaction-boundary-self', python3,
  args : [files('test-fact-store-forget-transaction-boundary.py'),
    '--self-test', meson.project_source_root()])

fact_store_connection_boundary_sources = files(
  'test-fact-store-connection-boundary.py',
  'fact_store_connection_boundary/__init__.py',
  'fact_store_connection_boundary/parser.py',
  'fact_store_connection_boundary/contract.py',
  'fact_store_connection_boundary/mutations.py',
)
test('fact-store-connection-boundary', python3,
  args : [files('test-fact-store-connection-boundary.py'),
    meson.project_source_root(), fact_store_connection_boundary_sources],
  timeout : 120)

test('fact-store-connection-boundary-self', python3,
  args : [files('test-fact-store-connection-boundary.py'),
    '--self-test', meson.project_source_root(),
    fact_store_connection_boundary_sources],
  timeout : 900,
  is_parallel : false)

test('fact-store-connection-boundary-parser', python3,
  args : [files('test-fact-store-connection-boundary-parser.py'),
    fact_store_connection_boundary_sources])

test('duckdb-test-seam-wiring', python3,
  args : [files('test-duckdb-test-seam-wiring.py'),
    meson.project_source_root()])

# Registered unconditionally: the gate it enforces is a property of the source
# tree, so a POSIX-only build must fail on a Windows hook that escapes it.
test('windows-artifact-test-hook-wiring', python3,
  args : [files('test-windows-artifact-test-hook-wiring.py'),
    meson.project_source_root()])

# Unconditional for the same reason.
test('service-credential-storage-test-hook-wiring', python3,
  args : [files('test-service-credential-storage-test-hook-wiring.py'),
    meson.project_source_root()])

test('duckdb-fixed-wal-lifecycle-boundary', python3,
  args : [files('test-duckdb-fixed-wal-lifecycle-boundary.py'),
    meson.project_source_root()])

test('secure-duckdb-ci-wiring', python3,
  args : [files('test-secure-duckdb-ci-wiring.py'),
    meson.project_source_root()])

# Every test registered under the secure gate, outside a Windows-only block,
# must be named by a meson test command in a POSIX job of each workflow: no
# POSIX secure step runs a whole suite, so an unnamed one runs nowhere
# (#1303).  The Windows secure leg is not checked.
# Unconditional, so a build without the secure bridge still checks it.
test('ci-secure-suites', python3,
  args : [files('test-ci-secure-suites.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env)
test('ci-secure-suites-self', python3,
  args : [files('test-ci-secure-suites.py'), '--self-test',
    meson.project_source_root()],
  env : python_strict_encoding_env)

# A failure code that is a multiple of 256 reaches the shell as exit status 0,
# so meson records a failing assertion as Ok.  Eleven files carried one.
#
# Both carry an explicit deadline because both were measured within a second
# of meson's 30s default on the Windows fact job, where the self-test timed
# out at 30.23s and the guard survived at 28.78s -- a margin, not a pass.
# They walk every C and Python unit in the tree following returned integer
# flows, so the cost tracks the tree's size and was always going to cross.
# Measured: 17.2-17.8s and 18.5-19.1s on a fast Linux box, 28.78s and past
# 30s on Windows.  120s is roughly 4x the Windows figure; the Windows job
# forbids a timeout multiplier, so the deadline has to be stated here.
test('exit-status-truncation', python3,
  args : [files('test-exit-status-truncation.py'),
    meson.project_source_root()],
  timeout : 120,
)

test('exit-status-truncation-self-test', python3,
  args : [
    files('test-exit-status-truncation.py'),
    '--self-test',
    meson.project_source_root(),
  ],
  timeout : 120,
)

# Each variant main of test-daemon-http-decide.c must be able to name the check
# that failed.  The exit status is 8 bits and that file carries codes well
# above 255, so the status alone cannot do it (#1062).
# A check defined in test-daemon-http-decide.c and called from nowhere runs
# nothing, and nothing failed when that happened: check_raw_login_contract
# lost its only caller in 5e9c2c85 and took seven /auth/refresh contract
# checks with it for two months (#1113).  Reachability is the property; the
# variant-diag guard below covers a different one.
decide_reachability = files('test-decide-check-reachability.py')
test('decide-check-reachability', python3,
  args : [decide_reachability, meson.project_source_root()])
test('decide-check-reachability-self-test', python3,
  args : [decide_reachability, '--self-test', meson.project_source_root()])

test('variant-diag-coverage', python3,
  args : [files('test-variant-diag-coverage.py'),
    meson.project_source_root()])

test('exit-status-boundaries', python3,
  args : [files('test-exit-status-boundaries.py'),
    meson.project_source_root()],
  # The repository-wide source and include scan takes about 49s on Linux and
  # exceeded 120s on the Windows full-suite runners under normal contention
  # (run 34916678396). Keep the test bounded while leaving measured headroom;
  # this is a test deadline, not a workflow timeout multiplier.
  timeout : 180,
)
test('exit-status-boundaries-self-test', python3,
  args : [
    files('test-exit-status-boundaries.py'),
    '--self-test',
    meson.project_source_root(),
  ],
)

if host_machine.system() != 'windows'
  exit_status_termination = executable(
    'test-exit-status-termination',
    'test-exit-status-termination.c',
    link_language : 'c',
  )
  test('exit-status-termination', exit_status_termination)

endif

exit_status_reporting = executable(
  'test-exit-status-reporting',
  'test-exit-status-reporting.c',
  include_directories : include_directories('.'),
  link_language : 'c',
)
test('exit-status-reporting', python3,
  args : [files('test-exit-status-reporting.py'),
    exit_status_reporting.full_path()],
  depends : exit_status_reporting)

test('meson-test-executable-dependencies', python3,
  args : [meson.current_source_dir() / '../tools'
      / 'check-meson-test-dependencies.py',
    meson.current_source_dir() / 'meson.build'])

if enable_secure_duckdb_bridge_opt.enabled()
  exit_status_nested_lambda = executable(
    'test-exit-status-nested-lambda',
    'fixtures/test-exit-status-nested-lambda.cpp',
    link_language : 'cpp',
    override_options : ['cpp_std=c++17'],
  )
  test('exit-status-nested-lambda', exit_status_nested_lambda)

  if host_machine.system() != 'windows'
    exit_status_nested_lambda_mutant = executable(
      'test-exit-status-nested-lambda-mutant',
      'fixtures/test-exit-status-nested-lambda.cpp',
      cpp_args : ['-DWYL_TEST_OUTER_RETURN_MUTATION'],
      link_language : 'cpp',
      override_options : ['cpp_std=c++17'],
    )
    test('exit-status-nested-lambda-outer-mutation', python3,
      args : [files('test-exit-status-main-mutation.py'),
        exit_status_nested_lambda_mutant.full_path()],
      depends : exit_status_nested_lambda_mutant)
  endif
endif

test('variant-diag-coverage-self-test', python3,
  args : [
    files('test-variant-diag-coverage.py'),
    '--self-test',
    meson.project_source_root(),
  ])

test('windows-ci-timeout-boundary', python3,
  args : [files('test-windows-ci-timeout-boundary.py'),
    meson.project_source_root()])

# The boundary checker is only worth what its own mutations prove.  Each
# mutation is applied inside the build-windows job, because one applied to the
# first match anywhere in the file can land in a job the checker is not
# supposed to guard and would then survive for the wrong reason.
test('windows-ci-timeout-boundary-self-test', python3,
  args : [
    files('test-windows-ci-timeout-boundary.py'),
    '--self-test',
    meson.project_source_root(),
  ])

test('fact-graph-status-boundary', python3,
  args : [files('test-fact-graph-status-boundary.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env)

test('fact-graph-status-boundary-self-test', python3,
  args : [files('test-fact-graph-status-boundary.py'), '--self-test',
    meson.project_source_root()],
  env : python_strict_encoding_env)

test('windows-appverifier-wiring', python3,
  args : [files('test-windows-appverifier-wiring.py'),
    meson.project_source_root()])

test('windows-artifact-handle-lifetime-boundary', python3,
  args : [files('test-windows-artifact-handle-lifetime-boundary.py'),
    meson.project_source_root()])

test('windows-artifact-handle-lifetime-boundary-self-test', python3,
  args : [files('test-windows-artifact-handle-lifetime-boundary.py'),
    '--self-test', meson.project_source_root()])

test('windows-temp-child-ownership-boundary', python3,
  args : [files('test-windows-temp-child-ownership-boundary.py'),
    meson.project_source_root()])

test('windows-temp-child-ownership-boundary-self-test', python3,
  args : [files('test-windows-temp-child-ownership-boundary.py'),
    '--self-test', meson.project_source_root()])

if host_machine.system() == 'linux'
  test('duckdb-compile-swap', python3,
    args : [files('test-duckdb-compile-swap.py'),
      meson.project_source_root()])
endif

test('fact-store-pinned-boundary', python3,
  args : [files('test-fact-store-pinned-boundary.py'),
    meson.project_source_root()],
  env : python_strict_encoding_env)

if host_machine.system() != 'windows'
  test('duckdb-numeric-boundary', python3,
    args : [files('test-secure-duckdb-numeric-boundary.py'),
      meson.project_source_root()])

  valgrind_gate = find_program(
    '../tools/run-valgrind-gate.sh',
  )

  # This gate exits 77 when valgrind is absent, which meson records as SKIP.
  # No workflow installs valgrind, so it has never actually run, and its
  # summary line is byte-indistinguishable from a legitimate opt-in skip --
  # which is how the repo reported the absence of leak checking as success
  # (#1059).  Leak detection now lives in the leak-detection CI job, which
  # runs client-smoke and daemon-http-decide-refresh under ASan and fails if
  # the sanitizer is missing rather than skipping.  Do not read a SKIP here as
  # evidence that leaks were checked; it only ever meant valgrind was absent.
  test('valgrind-smoke', valgrind_gate,
    args : [test_smoke.full_path()],
    depends : test_smoke,
    timeout : 120,
  )
endif

if get_option('enable_audit').disabled()
  test_daemon_checks_noaudit = executable('test-daemon-checks-noaudit',
    'test-daemon-checks-noaudit.c',
    '../wyrelog/daemon/checks.c',
    '../wyrelog/daemon/delta.c',
    c_args : [
      '-DWYL_TEST_DAEMON_CHECKS',
      '-DWYL_TEST_HANDLE_SEAMS',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_handle_test_seams_dep, wirelog_dep, sqlite_dep],
  )

  test('daemon-checks-noaudit', test_daemon_checks_noaudit, timeout : 120)

  if host_machine.system() != 'windows'
    readiness_persistent_has_fact = '0'
    if get_option('enable_fact_store').allowed()
      readiness_persistent_has_fact = '1'
    endif
    test('wyrelogd-readiness-persistent', find_program('sh'),
      args : [
        meson.current_source_dir() / 'check-wyrelogd-readiness-persistent.sh',
        wyrelogd_readiness_persistent_test_exe.full_path(),
        meson.project_source_root() / 'templates' / 'access',
        python3.full_path(),
        readiness_persistent_has_fact,
      ],
      depends : wyrelogd_readiness_persistent_test_exe,
      timeout : 120,
    )
  endif
endif

if get_option('enable_audit').allowed()
  audit_conn_test_env = environment()
  if host_machine.system() == 'windows' \
      and duckdb_provider == 'prebuilt'
    # Prepend the prebuilt subproject directory to PATH so the
    # Windows loader can find duckdb.dll at test run time. The DLL
    # is not in dependency.sources (that would feed it into the
    # static-archive link step and fail). Instead we add its
    # directory here.
    audit_conn_test_env.prepend('PATH',
      meson.project_source_root() / 'subprojects'
        / 'duckdb-prebuilt-windows-amd64-v2.0.0',
      separator : ';')
  endif

  test_audit_conn = executable('test-audit-conn',
    'test-audit-conn.c',
    include_directories : include_directories('../wyrelog'),
    c_args : [
      '-DWYL_TEST_DUCKDB_SCHEMA_PATH="' + meson.project_source_root() / 'templates' / 'access' / 'duckdb-schema.sql' + '"',
    ],
    dependencies : [service_exchange_private_dep],
  )

  audit_conn_timeout = host_machine.system() == 'windows' ? 120 : 60
  test('audit-conn', test_audit_conn, env : audit_conn_test_env,
    timeout : audit_conn_timeout)

  test_audit_conn_duckdb_hardening = executable(
    'test-audit-conn-duckdb-hardening',
    'test-audit-conn-duckdb-hardening.c',
    c_args : ['-DWYL_TEST_HANDLE_SEAMS'],
    include_directories : include_directories('../wyrelog'),
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep],
  )

  # Issue #920: DuckDB 2.0.0 compares 64-bit CountZeros results with
  # 32-bit unsigned-long builtins under clang-cl/LLP64.  Until #920 fixes
  # those assertion oracles, positive/effective source-Windows runtime is
  # temporarily waived.  The retained child and structural gates below are
  # not equivalent positive-open or effective-settings evidence.
  audit_duckdb_hardening_source_windows_waived = \
    host_machine.system() == 'windows' and \
    cc.get_id() == 'clang-cl' and \
    get_option('duckdb_source') == 'subproject'
  if not audit_duckdb_hardening_source_windows_waived
    test('audit-conn-duckdb-hardening',
      test_audit_conn_duckdb_hardening,
      env : audit_conn_test_env,
      timeout : 60,
    )
  endif
  test('audit-conn-duckdb-autoload-clean-runtime', python3,
    args : [
      files('test-audit-conn-duckdb-autoload-runtime.py'),
      '--mode', 'clean',
      '--duckdb-source', duckdb_provider,
      test_audit_conn_duckdb_hardening,
    ],
    env : audit_conn_test_env,
    timeout : 60,
  )
  test('audit-conn-duckdb-autoload-ambient-runtime', python3,
    args : [
      files('test-audit-conn-duckdb-autoload-runtime.py'),
      '--mode', 'ambient',
      '--duckdb-source', duckdb_provider,
      test_audit_conn_duckdb_hardening,
    ],
    env : audit_conn_test_env,
    timeout : 60,
  )
  test('audit-conn-duckdb-autoload-runtime-self-test', python3,
    args : [
      files('test-audit-conn-duckdb-autoload-runtime.py'),
      '--self-test',
    ],
    env : audit_conn_test_env,
  )
  test('audit-conn-duckdb-hardening-boundary', python3,
    args : [
      files('test-audit-conn-duckdb-hardening-boundary.py'),
      meson.project_source_root(),
    ],
    env : audit_conn_test_env,
  )
  test('audit-conn-duckdb-hardening-boundary-self-test', python3,
    args : [
      files('test-audit-conn-duckdb-hardening-boundary.py'),
      '--self-test',
      meson.project_source_root(),
    ],
    env : audit_conn_test_env,
  )

  test_service_exchange_projector = executable(
    'test-service-exchange-projector',
    'test-service-exchange-projector.c',
    c_args : ['-DWYL_HAS_AUDIT'],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [service_exchange_private_dep],
  )
  service_exchange_projector_timeout = host_machine.system() == 'windows' ? 300 : 180
  test('service-exchange-projector', test_service_exchange_projector,
    env : audit_conn_test_env, timeout : service_exchange_projector_timeout)

  test_service_exchange_private = executable(
    'test-service-exchange-private',
    'test-service-exchange-private.c',
    '../wyrelog/daemon/auth-registry-private.c',
    c_args : ['-DWYL_HAS_AUDIT', '-DWYL_AUTH_REGISTRY_TESTING'],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [service_exchange_private_dep],
  )
  test('service-exchange-private', test_service_exchange_private,
    env : audit_conn_test_env, timeout : 180)

  test_service_exchange_limiter_private = executable(
    'test-service-exchange-limiter-private',
    'test-service-exchange-limiter-private.c',
    c_args : ['-DWYL_HAS_AUDIT'],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [service_exchange_private_dep],
  )
  test('service-exchange-limiter-private',
    test_service_exchange_limiter_private,
    timeout : 180)

  test('service-exchange-projector-boundary', python3,
    args : [files('test-service-exchange-projector-boundary.py'),
      meson.project_source_root()],
    env : python_strict_encoding_env)

  test_daemon_startup_recovery = executable(
    'test-daemon-startup-recovery',
    'test-daemon-startup-recovery.c',
    c_args : ['-DWYL_HAS_AUDIT'],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [service_exchange_startup_private_dep],
  )
  test('daemon-startup-recovery', test_daemon_startup_recovery,
    env : audit_conn_test_env, timeout : 60)
  test('daemon-startup-recovery-boundary', python3,
    args : [files('test-daemon-startup-recovery-boundary.py'),
      meson.project_source_root()],
    env : python_strict_encoding_env)

  test_audit_emit = executable('test-audit-emit',
    'test-audit-emit.c',
    c_args : [
      '-DWYL_HAS_AUDIT',
      '-DWYL_TEST_HANDLE_SEAMS',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep],
  )

  test('audit-emit', test_audit_emit,
    env : audit_conn_test_env,
    timeout : 120,
  )

  test_daemon_checks = executable('test-daemon-checks',
    'test-daemon-checks.c',
    '../wyrelog/daemon/checks.c',
    '../wyrelog/daemon/delta.c',
    c_args : [
      '-DWYL_HAS_AUDIT',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep],
  )

  test('daemon-checks', test_daemon_checks, env : audit_conn_test_env)

  test_login_projection = executable('test-login-projection',
    'test-login-projection.c',
    c_args : [
      '-DWYL_HAS_AUDIT',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep, sqlite_dep],
  )

  test('login-projection', test_login_projection, env : audit_conn_test_env)

  test_daemon_delta = executable('test-daemon-delta',
    'test-daemon-delta.c',
    '../wyrelog/daemon/delta.c',
    c_args : [
      '-DWYL_HAS_AUDIT',
      '-DWYL_TEST_TEMPLATE_DIR="' + meson.project_source_root() / 'templates' / 'access' + '"',
    ],
    include_directories : [wyrelog_inc, include_directories('../wyrelog')],
    dependencies : [wyrelog_handle_test_seams_dep, duckdb_dep],
  )

  test('daemon-delta', test_daemon_delta, env : audit_conn_test_env)
endif

# The real console delivery is exercised by recursive-rule-packs-e2e;
# this focused test also covers startup state and source/handler teardown.
test_daemon_signals = executable('test-daemon-signals',
  'test-daemon-signals.c',
  include_directories : include_directories('../wyrelog'),
  dependencies : glib_dep,
)
test('daemon-signals', test_daemon_signals)

# Keep hosted Clang and the selected MSVC STL compatible across image updates.
test('windows-clang-env', python3,
  args : [files('test-windows-clang-env.py'), meson.project_source_root()])
test('windows-clang-env-self-test', python3,
  args : [files('test-windows-clang-env.py'), '--self-test', meson.project_source_root()])
