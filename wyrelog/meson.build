wyrelog_inc = include_directories('..')

wyrelog_public_headers = files(
  'audit.h',
  'break-glass.h',
  'decide.h',
  'engine.h',
  'error.h',
  'events.h',
  'handle.h',
  'perm.h',
  'session.h',
  'version.h',
  'wyrelog.h',
)

wyrelog_sources = files(
  'access/break-glass.c',
  'access/decision.c',
  'auth/jwt.c',
  'auth/mfa-enrollment.c',
  'auth/mfa-validator.c',
  'auth/service-auth-coordination.c',
  'auth/service-credential.c',
  'auth/service-credential-domain.c',
  'auth/service-credential-handoff-delivery-private.c',
  'auth/service-credential-operation-destination-private.c',
  'auth/service-exchange-audit-private.c',
  'auth/service-credential-operation-journal-private.c',
  'auth/service-credential-operation-coordinator-private.c',
  'auth/service-credential-operation-coordinator-auth-private.c',
  'auth/service-credential-operation-coordinator-proof-private.c',
  'auth/service-credential-operation-coordinator-journal-private.c',
  'auth/service-credential-operation-coordinator-fence-private.c',
  'auth/service-credential-operation-coordinator-recovery-private.c',
  'auth/service-credential-operation-coordinator-maintenance-private.c',
  'auth/service-credential-operation-coordinator-cancel-private.c',
  'auth/service-credential-operation-coordinator-remediate-private.c',
  'auth/service-credential-operation-coordinator-retirement-private.c',
  'auth/service-credential-operation-coordinator-execute-private.c',
  'auth/service-credential-operation-coordinator-status-private.c',
  'auth/service-credential-operation-coordinator-storage-private.c',
  'auth/service-credential-operation-storage-private.c',
  'auth/service-credential-operation-storage-windows-private.c',
  'auth/service-exchange-projector-private.c',
  'auth/totp.c',
  'audit/event.c',
  'daemon/auth-registry-private.c',
  'fact/graph-locator-darwin-private.c',
  'fact/open-reservation-private.c',
  'fact/replay-scheduler-private.c',
  'fact/offline-backup-manifest-private.c',
  'fact/offline-restore-journal-private.c',
  'fact/offline-restore-journal-store-private.c',
  'fact/offline-restore-journal-stage-private.c',
  'fact/offline-restore-stage-private.c',
  'fact/offline-restore-validation-private.c',
  'fact/graph-locator-private.c',
  'fact/reconcile-private.c',
  'fact/reconcile-move-private.c',
  'fact/root-writer-lease-private.c',
  'fact/recovery-mac-private.c',
  'fact/schema.c',
  'policy/service-permission-maintenance-private.c',
  'policy/store.c',
  'policy/store-lease.c',
  'wyl-boot.c',
  'wyl-decide.c',
  'wyl-dl-static.c',
  'wyl-engine.c',
  'wyl-error.c',
  'wyl-events.c',
  'wyl-fsm-permission-scope.c',
  'wyl-fsm-principal.c',
  'wyl-fsm-session.c',
  'wyl-guard-expr.c',
  'wyl-handle.c',
  'wyl-request-id.c',
  'wyl-id.c',
  'wyl-keyprovider-dev.c',
  'wyl-keyprovider-file.c',
  'wyl-log.c',
  'wyl-perm.c',
  'wyl-permission-scope.c',
  'wyl-session.c',
  'wyl-version.c',
)

if host_machine.system() == 'windows'
  wyrelog_sources += files('fact/graph-locator-windows-private.c')
  wyrelog_sources += files('fact/graph-windows-security-private.c')
  wyrelog_sources += files('fact/graph-artifact-windows-handle-private.c')
  wyrelog_sources += files('fact/graph-artifact-windows-locator-private.c')
  wyrelog_sources += files('fact/graph-artifact-windows-lock-private.c')
  wyrelog_sources += files('fact/graph-artifact-windows-namespace-private.c')
  wyrelog_sources += files('fact/artifact-io-session-windows-private.c')
  wyrelog_sources += files('fact/graph-artifact-transition-windows-private.c')
else
  wyrelog_sources += files('fact/graph-artifact-namespace-private.c')
  wyrelog_sources += files('fact/artifact-io-session-posix-private.c')
  wyrelog_sources += files('fact/graph-artifact-transition-posix-private.c')
  wyrelog_sources += files('fact/artifact-durability-posix-private.c')
endif

wyrelog_deps = [
  glib_dep,
  gio_dep,
  libchronoid_dep,
  sodium_dep,
  sqlite_dep,
  wirelog_dep,
]
if host_machine.system() == 'windows'
  advapi32_dep = meson.get_compiler('c').find_library('Advapi32',
    required : true)
  wyrelog_deps += advapi32_dep
else
  advapi32_dep = disabler()
endif

wyrelog_log_levels = {
  'none' : 0,
  'error' : 1,
  'warn' : 2,
  'info' : 3,
  'debug' : 4,
  'trace' : 5,
}
wyrelog_log_max = wyrelog_log_levels[get_option('wyrelog_log_max_level')]

wyrelog_c_args = [
  '-DWYL_LOG_MAX_LEVEL=' + wyrelog_log_max.to_string(),
]
wyrelog_override_options = []
if host_machine.system() == 'windows'
  wyrelog_c_args += ['-D_WIN32_WINNT=0x0602']
endif

daemon_http_private_dep = disabler()

if get_option('enable_audit').allowed()
  wyrelog_sources += files('audit/conn.c')
  wyrelog_deps += duckdb_dep
  wyrelog_c_args += '-DWYL_HAS_AUDIT'
endif
wyrelog_sources += files('fact/graph-artifact-durability-journal-codec-private.c')
wyrelog_sources += files('fact/publication-lock-event-private.c')
wyrelog_sources += files('fact/graph-artifact-durability-private.c')
wyrelog_sources += files('fact/graph-artifact-inventory-private.c')
wyrelog_sources += files('fact/graph-artifact-main-transition-private.c')
if get_option('enable_fact_store').allowed()
  wyrelog_sources += files('fact/compound.c',
    'fact/graph-seal-private.c',
    'fact/offline-backup-bundle-private.c',
    'fact/offline-backup-generation-private.c',
    'fact/offline-backup-source-private.c',
    'fact/offline-restore-commit-authority-private.c',
    'fact/offline-restore-coordinator-private.c',
    'fact/offline-restore-begin-private.c',
    'fact/offline-restore-prepare-private.c',
    'fact/offline-restore-resume-private.c',
    'fact/offline-restore-dry-run-private.c',
    'fact/offline-restore-rollback-private.c',
    'fact/legacy-store-identity-private.c', 'fact/query.c',
    'fact/provisioning-private.c', 'fact/replay-store-private.c',
    'fact/graph-program-private.c',
    'fact/rule-pack-private.c',
    'fact/replay.c', 'fact/runtime-private.c',
    'fact/tenant-admission-private.c',
    'fact/legacy-open-private.c',
    'fact/store.c',
    'fact/store-identity-private.c')
  if not get_option('enable_audit').allowed()
    wyrelog_deps += duckdb_dep
  endif
endif
if get_option('enable_fact_store').allowed()
  wyrelog_c_args += '-DWYL_HAS_FACT_STORE'
endif
if get_option('enable_secure_duckdb_bridge').enabled()
  wyrelog_sources += files('fact/offline-restore-stage-replay-private.c',
    'fact/offline-restore-validation-session-private.c',
    'fact/secure-duckdb-bridge-private.cc',
    'fact/secure-duckdb-file-handle-private.cc',
    'fact/secure-duckdb-filesystem-private.cc',
    'fact/provisioning-construct-private.c',
    'fact/provisioning-run-private.c',
    'fact/store-open-private.c')

  wyrelog_override_options += 'cpp_std=c++17'
  wyrelog_c_args += '-DWYL_HAS_SECURE_DUCKDB_BRIDGE'
endif
if get_option('require_template_manifest')
  wyrelog_c_args += '-DWYL_REQUIRE_TEMPLATE_MANIFEST'
endif

if get_option('enable_break_glass')
  wyrelog_c_args += '-DWYL_HAS_BREAK_GLASS'
endif

libwyrelog = library('wyrelog',
  wyrelog_sources,
  include_directories : wyrelog_inc,
  dependencies : wyrelog_deps,
  c_args : wyrelog_c_args,
  override_options : wyrelog_override_options,
  link_language : get_option('enable_secure_duckdb_bridge').enabled() ? 'cpp' : 'c',
  install : true,
  soversion : '0',
)

install_headers(wyrelog_public_headers, subdir : 'wyrelog')

wyrelog_dep = declare_dependency(
  link_with : libwyrelog,
  include_directories : wyrelog_inc,
  dependencies : [glib_dep, gio_dep],
)

# Deterministic engine-session checkpoints live only in this non-installed
# full-source test archive. Production shared/static libraries compile the
# same hot paths without WYL_TEST_HANDLE_SEAMS or any checkpoint symbols.
wyrelog_handle_test_seams_lib = static_library(
  'wyrelog-handle-test-seams',
  wyrelog_sources,
  include_directories : wyrelog_inc,
  dependencies : wyrelog_deps,
  c_args : wyrelog_c_args + ['-DWYL_TEST_HANDLE_SEAMS'],
  override_options : wyrelog_override_options,
  link_language : get_option('enable_secure_duckdb_bridge').enabled() ? 'cpp' : 'c',
  gnu_symbol_visibility : 'hidden',
  install : false,
  build_by_default : false,
)

wyrelog_handle_test_seams_dep = declare_dependency(
  link_with : wyrelog_handle_test_seams_lib,
  include_directories : wyrelog_inc,
  dependencies : [glib_dep, gio_dep],
  compile_args : ['-DWYL_TEST_HANDLE_SEAMS'],
)

# Host-only private companion: never installed and never linked into
# libwyrelog. Focused tests and the exact future #358 daemon owner opt in.
service_session_private_lib = static_library('wyrelog-service-session-private',
  'auth/service-session-private.c',
  'auth/service-jwt-private.c',
  include_directories : wyrelog_inc,
  dependencies : [wyrelog_dep, sodium_dep],
  install : false,
  build_by_default : false,
)

service_session_private_dep = declare_dependency(
  link_with : service_session_private_lib,
  dependencies : [wyrelog_dep],
)

# Shared, non-installed publication backend. Extracted from wyctl_exe so the
# same objects can be reused by focused tests today and the daemon in a later
# PR, with zero behavior change. The POSIX translation unit is unconditionally
# _GNU_SOURCE / syscall(SYS_renameat2, ...) and cannot compile under clang-cl,
# so it is selected only off-Windows; the Windows TU is #ifdef G_OS_WIN32 and is
# safe to list unconditionally (empty off-Windows).
publication_private_sources = [
  'wyctl/wyctl-publication-private.c',
  'wyctl/wyctl-publication-windows-private.c',
  'wyctl/wyctl-publication-backend-private.c',
]
if host_machine.system() != 'windows'
  publication_private_sources += 'wyctl/wyctl-publication-posix-private.c'
endif

publication_private_lib = static_library('wyrelog-publication-private',
  publication_private_sources,
  include_directories : wyrelog_inc,
  dependencies : [wyrelog_dep, sodium_dep],
  install : false,
  build_by_default : false,
)

publication_private_dep = declare_dependency(
  link_with : publication_private_lib,
  dependencies : [wyrelog_dep, sodium_dep],
)

if get_option('enable_audit').allowed()
  # Non-installed host companion for the daemon and focused private tests.
  # libwyrelog retains its canonical copies; every external private consumer
  # shares this single additional compilation context.
  service_exchange_private_lib = static_library(
    'wyrelog-service-exchange-private',
    'auth/service-exchange-private.c',
    'auth/service-exchange-limiter-private.c',
    'auth/service-exchange-audit-private.c',
    'auth/service-exchange-projector-private.c',
    include_directories : wyrelog_inc,
    dependencies : [wyrelog_dep, duckdb_dep, sqlite_dep, sodium_dep,
      libchronoid_dep, service_session_private_dep],
    c_args : ['-DWYL_HAS_AUDIT'],
    install : false,
    build_by_default : false,
  )
  service_exchange_private_dep = declare_dependency(
    link_with : [service_exchange_private_lib, service_session_private_lib],
    dependencies : [wyrelog_dep, duckdb_dep, sqlite_dep, sodium_dep,
      libchronoid_dep, service_session_private_dep],
  )

  service_exchange_startup_private_lib = static_library(
    'wyrelog-service-exchange-startup-private',
    'daemon/startup-recovery-private.c',
    include_directories : wyrelog_inc,
    dependencies : [service_exchange_private_dep],
    c_args : ['-DWYL_HAS_AUDIT'],
    install : false,
    build_by_default : false,
  )
  service_exchange_startup_private_dep = declare_dependency(
    link_with : service_exchange_startup_private_lib,
    dependencies : [service_exchange_private_dep],
  )
endif

build_client = libsoup_dep.found()

if build_client
  wyrelog_client_public_headers = files(
    'client.h',
  )

  wyrelog_client_sources = files(
    'audit/iter.c',
    'wyl-client-codec-private.c',
    'wyl-client-url-private.c',
    'wyl-client.c',
  )

  libwyrelog_client = library('wyrelog-client',
    wyrelog_client_sources,
    include_directories : wyrelog_inc,
    dependencies : [wyrelog_dep, glib_dep, gio_dep, libsoup_dep, sodium_dep],
    install : true,
    soversion : '0',
  )

  install_headers(wyrelog_client_public_headers, subdir : 'wyrelog')

  wyrelog_client_dep = declare_dependency(
    link_with : libwyrelog_client,
    include_directories : wyrelog_inc,
    dependencies : [wyrelog_dep, glib_dep, gio_dep],
  )

  wyctl_deps = [wyrelog_client_dep, glib_dep, gio_dep, libsoup_dep,
    sodium_dep, sqlite_dep, publication_private_dep]
  if host_machine.system() == 'windows'
    wyctl_deps += advapi32_dep
  endif
  wyctl_exe = executable('wyctl',
    files('wyctl/wyctl.c', 'wyctl/wyctl-config.c',
        'wyctl/wyctl-token-file.c'),
    include_directories : wyrelog_inc,
    dependencies : wyctl_deps,
    install : true,
  )

  install_data(
    'wyctl/org.wyrelog.wyctl.gschema.xml',
    install_dir : get_option('datadir') / 'glib-2.0' / 'schemas',
  )

  gnome = import('gnome')
  gnome.post_install(glib_compile_schemas : true)
else
  wyrelog_client_dep = disabler()
  wyctl_exe = disabler()
endif

wyrelogd_deps = [wyrelog_dep, glib_dep, gio_dep, sqlite_dep, wirelog_dep]
# Owner-only credential publication backend, shared with wyctl and focused
# tests. Linked unconditionally so the daemon can drive the escrow handoff
# executor used by the routed service-credential issue/rotate handlers; it
# transitively pulls only wyrelog_dep and sodium_dep.
wyrelogd_deps += publication_private_dep
wyrelogd_c_args = [
  '-DWYL_DEFAULT_TEMPLATE_DIR="' + get_option('datadir') / 'wyrelog' / 'access' + '"',
]
if libsoup_dep.found()
  daemon_http_private_lib = static_library('wyrelog-daemon-http-private',
    'daemon/http-guards-private.c',
    'daemon/http-ingress-private.c',
    'daemon/http-body-limit-private.c',
    'daemon/service-credential-handoff-private.c',
    include_directories : wyrelog_inc,
    dependencies : [glib_dep, gio_dep, libsoup_dep, publication_private_dep],
    install : false,
    build_by_default : false,
  )
  daemon_http_private_dep = declare_dependency(
    link_with : daemon_http_private_lib,
    dependencies : [glib_dep, gio_dep, libsoup_dep, publication_private_dep],
  )
  wyrelogd_deps += [libsoup_dep, sodium_dep, service_session_private_dep]
  wyrelogd_deps += daemon_http_private_dep
  wyrelogd_c_args += '-DWYL_HAS_DAEMON_HTTP'
endif
if get_option('enable_audit').allowed()
  wyrelogd_deps += service_exchange_private_dep
  wyrelogd_deps += service_exchange_startup_private_dep
  wyrelogd_c_args += '-DWYL_HAS_AUDIT'
elif get_option('enable_fact_store').allowed()
  wyrelogd_deps += duckdb_dep
endif
if get_option('enable_fact_store').allowed()
  wyrelogd_c_args += '-DWYL_HAS_FACT_STORE'
endif
# The provisioning coordinator + live secure open are now compiled into
# libwyrelog on every secure branch, Windows included, so the daemon may
# reference them wherever the bridge is enabled.
if get_option('enable_secure_duckdb_bridge').enabled()
  wyrelogd_c_args += '-DWYL_HAS_SECURE_DUCKDB_BRIDGE'
endif
if get_option('enable_break_glass')
  wyrelogd_c_args += '-DWYL_HAS_BREAK_GLASS'
endif

wyrelogd_sources = files(
    'daemon/checks.c',
    'daemon/delta.c',
    'daemon/fact-status.c',
    'daemon/http.c',
    'daemon/options.c',
    'daemon/runtime.c',
    'daemon/signals.c',
    'daemon/wyrelogd.c',
)
wyrelogd_exe = executable('wyrelogd',
  wyrelogd_sources,
  include_directories : wyrelog_inc,
  dependencies : wyrelogd_deps,
  c_args : wyrelogd_c_args,
  link_language : get_option('enable_secure_duckdb_bridge').enabled() ? 'cpp' : 'c',
  install : true,
)

wyrelogd_readiness_persistent_test_exe = disabler()
if host_machine.system() != 'windows' and get_option('enable_audit').disabled()
  # Compile-only daemon twin for the durable-root process proof. Production
  # wyrelogd retains disposable readiness stores and contains no override.
  wyrelogd_readiness_persistent_test_exe = executable(
    'wyrelogd-readiness-persistent-test',
    wyrelogd_sources,
    include_directories : wyrelog_inc,
    dependencies : wyrelogd_deps,
    c_args : wyrelogd_c_args + ['-DWYL_TEST_PERSISTENT_READINESS_STORE'],
    link_language : get_option('enable_secure_duckdb_bridge').enabled() ? 'cpp' : 'c',
    build_by_default : false,
    install : false,
  )
endif
