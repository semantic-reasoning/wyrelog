/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <glib.h>
#include <gio/gio.h>
#include <glib/gstdio.h>
#include <libsoup/soup.h>
#include <sodium.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#ifndef G_OS_WIN32
#include <termios.h>
#include <unistd.h>
#else
#include <io.h>
#include <windows.h>
#endif

#include "auth/totp.h"
#include "auth/mfa-enrollment-private.h"
#include "wyrelog/client.h"
#include "wyrelog/decide.h"
#include "wyrelog/policy/service-permission-maintenance-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/version.h"
#include "wyrelog/wyl-client-private.h"
#include "wyrelog/wyl-client-url-private.h"
#include "wyrelog/wyl-common-private.h"
#include "wyrelog/wyl-id-private.h"
#include "wyrelog/wyl-keyprovider-file-private.h"
#include "wyrelog/wyl-permission-scope-private.h"
#include "wyrelog/wyl-request-id-private.h"
#include "wyrelog/wyl-client-codec-private.h"
#include "wyctl-config.h"
#include "wyctl-token-file.h"
#include "wyctl-publication-private.h"

typedef struct
{
  gchar *daemon_url;
  gchar *timeout_ms_arg;
  gchar *ca_file;
  gchar *remote_tls;
  gchar *remote_tls_verify;
  gboolean data_client;
  GTlsDatabase *tls_database;
  gboolean allow_remote_http;
  gboolean show_version;
  gboolean readiness;
  /* Borrowed pointer to the GSettings handle opened once in main().
   * NULL when the schema is not installed or the operator set
   * WYCTL_DISABLE_GSETTINGS=1; the resolver treats NULL as "no
   * fallback available". */
  GSettings *settings;
} WyctlOptions;

typedef struct
{
  gchar *user;
  gchar *permission;
  gchar *resource;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlPolicyOptions;

/* The parsed numeric fields of the policy check / explain request guard;
 * the location class stays in WyctlPolicyOptions.  present is FALSE when
 * no guard option was given, and the decision then carries none. */
typedef struct
{
  gboolean present;
  gint64 timestamp;
  gint64 risk;
} WyctlPolicyGuard;

typedef struct
{
  gchar *filter;
  gchar *limit_arg;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlAuditOptions;

typedef struct
{
  gchar *subject;
  gchar *perm;
  gchar *scope;
  gchar *event;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlPolicyPermissionOptions;

typedef struct
{
  gchar *subject;
  gchar *role;
  gchar *scope;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlPolicyRoleOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlGraphOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *namespace_id;
  gchar *relation;
  gchar *schema_version_arg;
  gchar *columns_arg;
  gchar *max_rows_arg;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactSchemaOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *file;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactRulePackOptions;

typedef struct
{
  gchar *tenant;
  gchar *dimension;
  gchar *limit_arg;
  gchar *row_limit_arg;
  gchar *rate_per_second_arg;
  gchar *burst_arg;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactQuotaOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactPhysicalRecomputeOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *batch_id;
  gchar *operation_id;
  gchar *payload_digest;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactQuotaOperationOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *namespace_id;
  gchar *relation;
  gchar *schema_version_arg;
  gchar *batch_id;
  gchar *idempotency_key;
  gchar *format;
  gchar *input;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactPutOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *namespace_id;
  gchar *relation;
  gchar *schema_version_arg;
  gchar *batch_id;
  gchar *operator_id;
  gchar *reason;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
  gboolean confirm;
} WyctlFactForgetOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *access_token_file;
} WyctlFactStatusOptions;

typedef struct
{
  gchar *scope;
  gchar *tenant;
  gchar *graph;
  gchar *bundle;
  gchar *digest;
  gchar *uuid;
  gchar *revision_arg;
  gchar *format;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
  gboolean confirm;
  gboolean retry_begin;
} WyctlFactRestoreOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
  gboolean confirm;
} WyctlGraphSealOptions;

typedef struct
{
  gchar *subject;
  gchar *tenant;
  gchar *request_id;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
  gboolean yes;
} WyctlUserOptions;

typedef struct
{
  gchar *name;
  gchar *delete_tenant;
  gchar *request_id;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
  gboolean confirm;
  gchar *to;
} WyctlTenantOptions;

typedef struct
{
  gchar *store_path;
  gchar *keyprovider_path;
  gchar **assignments;
} WyctlTenantAssignOwnerOptions;

typedef struct
{
  gchar *tenant;
  gchar *ops;
  gchar **graphs;
  gboolean all_graphs;
  gchar *expires_in_arg;
  gchar *credential_id;
  gchar *output;
  gchar *request_id;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlTenantDataCredentialOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlFactVerifyOptions;

typedef struct
{
  gchar *tenant;
  gchar *graph;
  gchar *query;
  gchar *output;
  gchar *limit_arg;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlDatalogQueryOptions;

typedef struct
{
  gchar *keyprovider_path;
  gchar *store_path;
  gchar *from_keyprovider_path;
  gchar *to_keyprovider_path;
} WyctlKeyOptions;

typedef struct
{
  gchar *store_path;
  gchar *keyprovider_path;
  gchar *manifest_path;
  gchar *output_path;
  gchar *receipt_path;
} WyctlServicePermissionClosureOptions;

typedef struct
{
  gchar *subject;
  gchar *store_path;
  gchar *keyprovider_path;
  gchar *access_token_file;
} WyctlMfaOptions;

typedef struct
{
  gchar *credential_file;
  gchar *token_output;
} WyctlServiceTokenOptions;

typedef struct
{
  gchar *subject;
  gchar *tenant;
  gchar *token_output;
  gchar *refresh_token_output;
  gchar *access_token_file;
  gchar *refresh_token_file;
  gboolean skip_mfa;
} WyctlHumanAuthOptions;

typedef struct
{
  gchar *operation;
  gchar *subject;
  gchar *credential_id;
  gchar *tenant;
  gchar *destination;
  gchar *expires_at_us_arg;
  gchar *request_id;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlServiceCredentialOptions;

typedef struct
{
  gchar *subject;
  gchar *display_name;
  gchar *tenant;
  gchar *request_id;
  gchar *access_token_file;
  gchar *guard_timestamp_arg;
  gchar *guard_loc_class;
  gchar *guard_risk_arg;
} WyctlServicePrincipalOptions;

static void
wyctl_options_clear (WyctlOptions *opts)
{
  g_clear_pointer (&opts->daemon_url, g_free);
  g_clear_pointer (&opts->ca_file, g_free);
  g_clear_pointer (&opts->remote_tls, g_free);
  g_clear_pointer (&opts->remote_tls_verify, g_free);
  g_clear_object (&opts->tls_database);
  g_clear_pointer (&opts->timeout_ms_arg, g_free);
  /* opts->settings is borrowed from main()'s GSettings owner. */
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlOptions, wyctl_options_clear);

static void
wyctl_human_auth_options_clear (WyctlHumanAuthOptions *opts)
{
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->token_output, g_free);
  g_clear_pointer (&opts->refresh_token_output, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->refresh_token_file, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlHumanAuthOptions,
    wyctl_human_auth_options_clear);

static void
wyctl_policy_options_clear (WyctlPolicyOptions *opts)
{
  g_clear_pointer (&opts->user, g_free);
  g_clear_pointer (&opts->permission, g_free);
  g_clear_pointer (&opts->resource, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlPolicyOptions,
    wyctl_policy_options_clear);

static void
wyctl_audit_options_clear (WyctlAuditOptions *opts)
{
  g_clear_pointer (&opts->filter, g_free);
  g_clear_pointer (&opts->limit_arg, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlAuditOptions, wyctl_audit_options_clear);

static void
wyctl_policy_permission_options_clear (WyctlPolicyPermissionOptions *opts)
{
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->perm, g_free);
  g_clear_pointer (&opts->scope, g_free);
  g_clear_pointer (&opts->event, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlPolicyPermissionOptions,
    wyctl_policy_permission_options_clear);

static void
wyctl_policy_role_options_clear (WyctlPolicyRoleOptions *opts)
{
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->role, g_free);
  g_clear_pointer (&opts->scope, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlPolicyRoleOptions,
    wyctl_policy_role_options_clear);

static void
wyctl_graph_options_clear (WyctlGraphOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlGraphOptions, wyctl_graph_options_clear);

static void
wyctl_fact_schema_options_clear (WyctlFactSchemaOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->namespace_id, g_free);
  g_clear_pointer (&opts->relation, g_free);
  g_clear_pointer (&opts->schema_version_arg, g_free);
  g_clear_pointer (&opts->columns_arg, g_free);
  g_clear_pointer (&opts->max_rows_arg, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactSchemaOptions,
    wyctl_fact_schema_options_clear);

static void
wyctl_fact_rule_pack_options_clear (WyctlFactRulePackOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->file, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactRulePackOptions,
    wyctl_fact_rule_pack_options_clear);

static void
wyctl_fact_quota_options_clear (WyctlFactQuotaOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->dimension, g_free);
  g_clear_pointer (&opts->limit_arg, g_free);
  g_clear_pointer (&opts->row_limit_arg, g_free);
  g_clear_pointer (&opts->rate_per_second_arg, g_free);
  g_clear_pointer (&opts->burst_arg, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactQuotaOptions,
    wyctl_fact_quota_options_clear);

static void
wyctl_fact_physical_recompute_options_clear (WyctlFactPhysicalRecomputeOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactPhysicalRecomputeOptions,
    wyctl_fact_physical_recompute_options_clear);

static void
wyctl_fact_quota_operation_options_clear
  (WyctlFactQuotaOperationOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->batch_id, g_free);
  g_clear_pointer (&opts->operation_id, g_free);
  g_clear_pointer (&opts->payload_digest, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactQuotaOperationOptions,
    wyctl_fact_quota_operation_options_clear);

static void
wyctl_fact_put_options_clear (WyctlFactPutOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->namespace_id, g_free);
  g_clear_pointer (&opts->relation, g_free);
  g_clear_pointer (&opts->schema_version_arg, g_free);
  g_clear_pointer (&opts->batch_id, g_free);
  g_clear_pointer (&opts->idempotency_key, g_free);
  g_clear_pointer (&opts->format, g_free);
  g_clear_pointer (&opts->input, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactPutOptions,
    wyctl_fact_put_options_clear);

static void
wyctl_fact_forget_options_clear (WyctlFactForgetOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->namespace_id, g_free);
  g_clear_pointer (&opts->relation, g_free);
  g_clear_pointer (&opts->schema_version_arg, g_free);
  g_clear_pointer (&opts->batch_id, g_free);
  g_clear_pointer (&opts->operator_id, g_free);
  g_clear_pointer (&opts->reason, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactForgetOptions,
    wyctl_fact_forget_options_clear);

static void
wyctl_fact_status_options_clear (WyctlFactStatusOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactStatusOptions,
    wyctl_fact_status_options_clear);

static void
wyctl_fact_restore_options_clear (WyctlFactRestoreOptions *opts)
{
  g_clear_pointer (&opts->scope, g_free);
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->bundle, g_free);
  g_clear_pointer (&opts->digest, g_free);
  g_clear_pointer (&opts->uuid, g_free);
  g_clear_pointer (&opts->revision_arg, g_free);
  g_clear_pointer (&opts->format, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactRestoreOptions,
    wyctl_fact_restore_options_clear);

static void
wyctl_graph_seal_options_clear (WyctlGraphSealOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlGraphSealOptions,
    wyctl_graph_seal_options_clear);

static void
wyctl_user_options_clear (WyctlUserOptions *opts)
{
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->request_id, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlUserOptions,
    wyctl_user_options_clear);

static void
wyctl_tenant_options_clear (WyctlTenantOptions *opts)
{
  g_clear_pointer (&opts->delete_tenant, g_free);
  g_clear_pointer (&opts->to, g_free);
  g_clear_pointer (&opts->name, g_free);
  g_clear_pointer (&opts->request_id, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlTenantOptions,
    wyctl_tenant_options_clear);

static void
wyctl_tenant_assign_owner_options_clear (WyctlTenantAssignOwnerOptions *opts)
{
  g_clear_pointer (&opts->store_path, g_free);
  g_clear_pointer (&opts->keyprovider_path, g_free);
  g_clear_pointer (&opts->assignments, g_strfreev);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlTenantAssignOwnerOptions,
    wyctl_tenant_assign_owner_options_clear);

static void
wyctl_tenant_data_credential_options_clear
  (WyctlTenantDataCredentialOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->ops, g_free);
  g_clear_pointer (&opts->graphs, g_strfreev);
  g_clear_pointer (&opts->expires_in_arg, g_free);
  g_clear_pointer (&opts->credential_id, g_free);
  g_clear_pointer (&opts->output, g_free);
  g_clear_pointer (&opts->request_id, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlTenantDataCredentialOptions,
    wyctl_tenant_data_credential_options_clear);

static void
wyctl_fact_verify_options_clear (WyctlFactVerifyOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlFactVerifyOptions,
    wyctl_fact_verify_options_clear);

static void
wyctl_datalog_query_options_clear (WyctlDatalogQueryOptions *opts)
{
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->graph, g_free);
  g_clear_pointer (&opts->query, g_free);
  g_clear_pointer (&opts->output, g_free);
  g_clear_pointer (&opts->limit_arg, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlDatalogQueryOptions,
    wyctl_datalog_query_options_clear);

static void
wyctl_key_options_clear (WyctlKeyOptions *opts)
{
  g_clear_pointer (&opts->keyprovider_path, g_free);
  g_clear_pointer (&opts->store_path, g_free);
  g_clear_pointer (&opts->from_keyprovider_path, g_free);
  g_clear_pointer (&opts->to_keyprovider_path, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlKeyOptions, wyctl_key_options_clear);

static void
wyctl_service_permission_closure_options_clear
  (WyctlServicePermissionClosureOptions * opts)
{
  g_clear_pointer (&opts->store_path, g_free);
  g_clear_pointer (&opts->keyprovider_path, g_free);
  g_clear_pointer (&opts->manifest_path, g_free);
  g_clear_pointer (&opts->output_path, g_free);
  g_clear_pointer (&opts->receipt_path, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlServicePermissionClosureOptions,
    wyctl_service_permission_closure_options_clear);

static void
wyctl_mfa_options_clear (WyctlMfaOptions *opts)
{
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->store_path, g_free);
  g_clear_pointer (&opts->keyprovider_path, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlMfaOptions, wyctl_mfa_options_clear);

static void
wyctl_service_token_options_clear (WyctlServiceTokenOptions *opts)
{
  g_clear_pointer (&opts->credential_file, g_free);
  g_clear_pointer (&opts->token_output, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlServiceTokenOptions,
    wyctl_service_token_options_clear);

static void
wyctl_service_credential_options_clear (WyctlServiceCredentialOptions *opts)
{
  g_clear_pointer (&opts->operation, g_free);
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->credential_id, g_free);
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->destination, g_free);
  g_clear_pointer (&opts->expires_at_us_arg, g_free);
  g_clear_pointer (&opts->request_id, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlServiceCredentialOptions,
    wyctl_service_credential_options_clear);

static void
wyctl_service_principal_options_clear (WyctlServicePrincipalOptions *opts)
{
  g_clear_pointer (&opts->subject, g_free);
  g_clear_pointer (&opts->display_name, g_free);
  g_clear_pointer (&opts->tenant, g_free);
  g_clear_pointer (&opts->request_id, g_free);
  g_clear_pointer (&opts->access_token_file, g_free);
  g_clear_pointer (&opts->guard_timestamp_arg, g_free);
  g_clear_pointer (&opts->guard_loc_class, g_free);
  g_clear_pointer (&opts->guard_risk_arg, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlServicePrincipalOptions,
    wyctl_service_principal_options_clear);

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WyctlSensitiveText,
    wyctl_sensitive_text_clear);

#define WYCTL_DEFAULT_TIMEOUT_MS 2000
/* One hour: long enough to await a large fact batch, heavy query or long
 * erasure, while every request stays bounded (#1324, #1327). */
#define WYCTL_MAX_TIMEOUT_MS 3600000
#define WYCTL_AUDIT_DEFAULT_LIMIT 100
#define WYCTL_AUDIT_MAX_LIMIT 100
#define WYCTL_KEYPROVIDER_FILE_BYTES 32

typedef gchar WyctlSensitiveChar;

static void
wyctl_sensitive_string_free (WyctlSensitiveChar *value)
{
  if (value == NULL)
    return;
  sodium_memzero (value, strlen (value));
  g_free (value);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (WyctlSensitiveChar, wyctl_sensitive_string_free);

typedef struct
{
  GCancellable *cancellable;
  GCond cond;
  GMutex mutex;
  gboolean done;
  guint timeout_ms;
} WyctlTimeout;

static gpointer
timeout_thread_func (gpointer data)
{
  WyctlTimeout *timeout = data;

  g_mutex_lock (&timeout->mutex);
  gint64 deadline = g_get_monotonic_time () + (gint64) timeout->timeout_ms
      * 1000;
  while (!timeout->done) {
    if (!g_cond_wait_until (&timeout->cond, &timeout->mutex, deadline))
      break;
  }
  if (!timeout->done)
    g_cancellable_cancel (timeout->cancellable);
  g_mutex_unlock (&timeout->mutex);

  return NULL;
}

static gboolean
parse_timeout_ms (const gchar *raw, guint *out_timeout_ms)
{
  if (raw == NULL) {
    *out_timeout_ms = WYCTL_DEFAULT_TIMEOUT_MS;
    return TRUE;
  }

  if (raw[0] == '\0')
    return FALSE;

  errno = 0;
  gchar *end = NULL;
  gint64 parsed = g_ascii_strtoll (raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0')
    return FALSE;

  if (parsed < 1 || parsed > WYCTL_MAX_TIMEOUT_MS)
    return FALSE;

  *out_timeout_ms = (guint) parsed;
  return TRUE;
}

static gboolean
parse_nonnegative_int64 (const gchar *raw, gint64 *out_value)
{
  if (raw == NULL || raw[0] == '\0' || out_value == NULL)
    return FALSE;

  errno = 0;
  gchar *end = NULL;
  gint64 parsed = g_ascii_strtoll (raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0' || parsed < 0)
    return FALSE;

  *out_value = parsed;
  return TRUE;
}

static gboolean
parse_positive_uint32 (const gchar *raw, guint32 *out_value)
{
  if (raw == NULL || raw[0] == '\0' || out_value == NULL)
    return FALSE;

  errno = 0;
  gchar *end = NULL;
  gint64 parsed = g_ascii_strtoll (raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0' || parsed < 1 ||
      parsed > G_MAXUINT32)
    return FALSE;

  *out_value = (guint32) parsed;
  return TRUE;
}

static gboolean
parse_positive_uint64 (const gchar *raw, guint64 *out_value)
{
  if (raw == NULL || raw[0] == '\0' || out_value == NULL || raw[0] == '-')
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  guint64 parsed = g_ascii_strtoull (raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0' || parsed == 0)
    return FALSE;
  *out_value = parsed;
  return TRUE;
}

static gboolean
parse_audit_limit (const gchar *raw, guint *out_limit)
{
  if (out_limit == NULL)
    return FALSE;
  if (raw == NULL) {
    *out_limit = WYCTL_AUDIT_DEFAULT_LIMIT;
    return TRUE;
  }
  if (raw[0] == '\0')
    return FALSE;

  errno = 0;
  gchar *end = NULL;
  gint64 parsed = g_ascii_strtoll (raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0' || parsed < 1 ||
      parsed > WYCTL_AUDIT_MAX_LIMIT)
    return FALSE;

  *out_limit = (guint) parsed;
  return TRUE;
}

static gboolean
normalize_access_token_file (gchar *access_token, gsize access_token_size)
{
  if (access_token_size == 0)
    return FALSE;

  for (gsize i = 0; i < access_token_size; i++) {
    if (access_token[i] == '\0')
      return FALSE;
  }

  gsize token_len = access_token_size;
  if (access_token[token_len - 1] == '\n') {
    token_len--;
    if (token_len > 0 && access_token[token_len - 1] == '\r')
      token_len--;
  }
  if (token_len == 0)
    return FALSE;

  for (gsize i = 0; i < token_len; i++) {
    if (g_ascii_isspace (access_token[i]) || g_ascii_iscntrl (access_token[i]))
      return FALSE;
  }
  for (gsize i = token_len; i < access_token_size; i++) {
    if (access_token[i] != '\r' && access_token[i] != '\n')
      return FALSE;
  }

  access_token[token_len] = '\0';
  return TRUE;
}

static void
append_json_string (GString *json, const gchar *value)
{
  g_string_append_c (json, '"');
  for (const guchar * p = (const guchar *)value; p != NULL && *p != '\0'; p++) {
    switch (*p) {
      case '"':
        g_string_append (json, "\\\"");
        break;
      case '\\':
        g_string_append (json, "\\\\");
        break;
      case '\b':
        g_string_append (json, "\\b");
        break;
      case '\f':
        g_string_append (json, "\\f");
        break;
      case '\n':
        g_string_append (json, "\\n");
        break;
      case '\r':
        g_string_append (json, "\\r");
        break;
      case '\t':
        g_string_append (json, "\\t");
        break;
      default:
        if (*p < 0x20)
          g_string_append_printf (json, "\\u%04x", (guint) * p);
        else
          g_string_append_c (json, (gchar) * p);
        break;
    }
  }
  g_string_append_c (json, '"');
}

static void
append_json_nullable_string_member (GString *json, const gchar *name,
    const gchar *value)
{
  append_json_string (json, name);
  g_string_append_c (json, ':');
  if (value == NULL)
    g_string_append (json, "null");
  else
    append_json_string (json, value);
}

static void
append_audit_event_json (GString *json, const WylAuditEvent *event)
{
  g_autofree gchar *id = wyl_audit_event_dup_id_string (event);

  g_string_append_c (json, '{');
  append_json_nullable_string_member (json, "id", id);
  g_string_append_printf (json, ",\"created_at_us\":%" G_GINT64_FORMAT,
      wyl_audit_event_get_created_at_us (event));
  g_string_append_c (json, ',');
  append_json_nullable_string_member (json, "subject_id",
      wyl_audit_event_get_subject_id (event));
  g_string_append_c (json, ',');
  append_json_nullable_string_member (json, "action",
      wyl_audit_event_get_action (event));
  g_string_append_c (json, ',');
  append_json_nullable_string_member (json, "resource_id",
      wyl_audit_event_get_resource_id (event));
  g_string_append_c (json, ',');
  append_json_nullable_string_member (json, "deny_reason",
      wyl_audit_event_get_deny_reason (event));
  g_string_append_c (json, ',');
  append_json_nullable_string_member (json, "deny_origin",
      wyl_audit_event_get_deny_origin (event));
  g_string_append_c (json, ',');
  append_json_nullable_string_member (json, "request_id",
      wyl_audit_event_get_request_id (event));
  g_string_append_printf (json, ",\"decision\":%d}",
      wyl_audit_event_get_decision (event));
}

static gchar *
build_daemon_path_uri (const gchar *daemon_url, const gchar *path)
{
  g_autofree gchar *root = g_strdup (daemon_url);

  while (root[0] != '\0' && g_str_has_suffix (root, "/"))
    root[strlen (root) - 1] = '\0';
  return g_strdup_printf ("%s%s", root, path);
}

static gchar *
build_healthz_uri (const gchar *daemon_url)
{
  return build_daemon_path_uri (daemon_url, "/healthz");
}

static gchar *
build_readyz_json_uri (const gchar *daemon_url)
{
  return build_daemon_path_uri (daemon_url, "/readyz?format=json");
}

static gboolean
daemon_url_is_valid (const gchar *daemon_url)
{
  if (daemon_url == NULL || daemon_url[0] == '\0')
    return FALSE;

  g_autoptr (GError) error = NULL;
  g_autoptr (GUri) uri = g_uri_parse (daemon_url, G_URI_FLAGS_NONE, &error);
  if (uri == NULL)
    return FALSE;

  const gchar *scheme = g_uri_get_scheme (uri);
  return g_strcmp0 (scheme, "http") == 0 || g_strcmp0 (scheme, "https") == 0;
}

static wyrelog_error_t
wyctl_new_client (const WyctlOptions *opts, const gchar *url, WylClient **client)
{
  gboolean verify_off = g_strcmp0 (opts->remote_tls_verify, "off") == 0;
  gboolean allow_http = opts->allow_remote_http || g_strcmp0 (opts->remote_tls, "off") == 0;
  if (!wyl_client_human_url_is_allowed (url, allow_http)) {
    g_printerr ("wyctl: daemon URL requires HTTPS or explicit development HTTP\n");
    return WYRELOG_E_INVALID;
  }
  g_autoptr (GUri) uri = g_uri_parse (url, G_URI_FLAGS_NONE, NULL);
  gboolean plaintext = g_str_equal (g_uri_get_scheme (uri), "http")
      && !wyl_client_secret_url_is_canonical_literal_loopback (url);
  if (opts->data_client && (verify_off || plaintext) && g_strcmp0 (url, opts->daemon_url) != 0) {
    g_printerr ("wyctl: insecure transport options require the exact explicit daemon URL\n");
    return WYRELOG_E_INVALID;
  }
  wyrelog_error_t rc;
  if (opts->data_client) {
    WylClientDataTransport transport = WYL_CLIENT_DATA_TRANSPORT_DEFAULT;
    if (allow_http)
      transport |= WYL_CLIENT_DATA_TRANSPORT_ALLOW_HTTP;
    if (verify_off)
      transport |= WYL_CLIENT_DATA_TRANSPORT_SKIP_TLS_VERIFY;
    rc = wyl_client_new_for_data (url, transport, NULL, client);
  } else {
    rc = wyl_client_new (url, client);
  }
  if (rc != WYRELOG_E_OK)
    return rc;
  wyl_client_configure_transport (*client, allow_http, opts->tls_database);
  if (plaintext || verify_off) {
    g_autofree gchar *origin = g_uri_join (G_URI_FLAGS_NONE, g_uri_get_scheme (uri),
            NULL, g_uri_get_host (uri), g_uri_get_port (uri), "", NULL, NULL);
    g_autofree gchar *safe_origin = g_strescape (origin, NULL);
    if (plaintext)
      g_printerr ("wyctl: warning: credential or token travels unencrypted to %s\n",
          safe_origin);
    if (verify_off)
      g_printerr ("wyctl: warning: server identity is not verified for %s\n", safe_origin);
  }
  return WYRELOG_E_OK;
}

/* Do not construct GIO's GNOME resolver until its schemas are reachable:
 * its instance initializer aborts before is_supported() can reject it. */
static gboolean
wyctl_check_proxy_environment (void)
{
  if (g_strcmp0 (g_getenv ("GIO_USE_PROXY_RESOLVER"), "dummy") == 0)
    return TRUE;

  static const gchar *schemas[] = {
    "org.gnome.system.proxy", "org.gnome.system.proxy.http",
    "org.gnome.system.proxy.https", "org.gnome.system.proxy.ftp",
    "org.gnome.system.proxy.socks",
  };
  GSettingsSchemaSource *source = g_settings_schema_source_get_default ();
  const gchar *missing = NULL;
  for (gsize i = 0; i < G_N_ELEMENTS (schemas); i++) {
    g_autoptr (GSettingsSchema) schema = source != NULL ?
        g_settings_schema_source_lookup (source, schemas[i], TRUE) : NULL;
    if (schema == NULL) {
      missing = schemas[i];
      break;
    }
  }
  if (missing == NULL)
    return TRUE;

  /* TLS backend discovery initializes GIO's module registry without
   * instantiating any proxy resolver. Hosts without the GNOME extension
   * do not need GNOME schemas. Extension lookup loads types, not instances. */
  g_tls_backend_get_default ();
  GIOExtensionPoint *point = g_io_extension_point_lookup
        (G_PROXY_RESOLVER_EXTENSION_POINT_NAME);
  if (point == NULL ||
      g_io_extension_point_get_extension_by_name (point, "gnome") == NULL)
    return TRUE;

  /* An unavailable or unsupported requested resolver can fall back to
   * GNOME. Only the built-in dummy resolver safely bypasses this check. */
  g_printerr ("wyctl: proxy settings unavailable: missing schema '%s'; "
      "restore GNOME proxy schemas through XDG_DATA_DIRS or "
      "GSETTINGS_SCHEMA_DIR, or set GIO_USE_PROXY_RESOLVER=dummy "
      "if direct access without a proxy is intended\n", missing);
  return FALSE;
}

/* Send MSG on SESSION and read the response, cancelling the exchange
 * once TIMEOUT_MS have passed.  That deadline is the only bound: libsoup's
 * own 60 s I/O timeout would otherwise drop an answer a longer budget
 * allows (#1327). */
static GBytes *
wyctl_send_and_read_bounded (SoupSession *session, SoupMessage *msg,
    guint timeout_ms, GError **error)
{
  soup_session_set_timeout (session, 0);
  g_autoptr (GCancellable) cancellable = g_cancellable_new ();
  WyctlTimeout timeout = {
    .cancellable = cancellable,
    .timeout_ms = timeout_ms,
  };
  g_cond_init (&timeout.cond);
  g_mutex_init (&timeout.mutex);
  GThread *timeout_thread = g_thread_new ("wyctl-timeout", timeout_thread_func,
          &timeout);

  GBytes *body = soup_session_send_and_read (session, msg, cancellable,
          error);

  g_mutex_lock (&timeout.mutex);
  timeout.done = TRUE;
  g_cond_signal (&timeout.cond);
  g_mutex_unlock (&timeout.mutex);
  g_thread_join (timeout_thread);
  g_mutex_clear (&timeout.mutex);
  g_cond_clear (&timeout.cond);
  return body;
}

static int
send_status_probe (const WyctlOptions *global_opts, const gchar *uri, guint timeout_ms, guint *out_status,
    gchar **out_body, gchar **out_data_transport)
{
  g_autoptr (SoupMessage) msg = soup_message_new ("GET", uri);
  if (out_status == NULL || out_body == NULL || msg == NULL)
    return 2;
  *out_status = 0;
  g_clear_pointer (out_body, g_free);

  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (SoupSession) session = soup_session_new ();
  wyl_client_apply_transport (session, uri, global_opts->allow_remote_http,
      global_opts->tls_database);
  soup_message_add_flags (msg, SOUP_MESSAGE_NO_REDIRECT);
  g_autoptr (GError) io_error = NULL;
  g_autoptr (GBytes) body = wyctl_send_and_read_bounded (session, msg,
          timeout_ms, &io_error);

  if (body == NULL)
    return 1;

  *out_status = soup_message_get_status (msg);
  gsize body_size = 0;
  const gchar *body_data = g_bytes_get_data (body, &body_size);
  *out_body = g_strndup (body_data, body_size);
  if (out_data_transport != NULL) {
    const gchar *transport = soup_message_headers_get_one (
      soup_message_get_response_headers (msg), "Wyrelog-Remote-Data-Transport");
    if (g_strcmp0 (transport, "plaintext") == 0 || g_strcmp0 (transport, "tls") == 0
        || g_strcmp0 (transport, "mtls") == 0
        || g_strcmp0 (transport, "proxy-unix") == 0 || g_strcmp0 (transport, "proxy-mtls") == 0)
      *out_data_transport = g_strdup (transport);
  }
  return 0;
}

static const gchar *
skip_json_ws (const gchar *p)
{
  while (p != NULL && g_ascii_isspace (*p))
    p++;
  return p;
}

static gboolean
parse_json_code_string (const gchar **inout_p, gchar **out_value)
{
  const gchar *p = skip_json_ws (*inout_p);
  if (p == NULL || *p != '"' || out_value == NULL)
    return FALSE;
  p++;

  const gchar *start = p;
  while (g_ascii_isalnum (*p) || *p == '_')
    p++;
  if (p == start || *p != '"')
    return FALSE;

  *out_value = g_strndup (start, (gsize) (p - start));
  *inout_p = p + 1;
  return TRUE;
}

static gboolean
skip_json_string_value (const gchar **inout_p)
{
  const gchar *p = skip_json_ws (*inout_p);
  if (p == NULL || *p != '"')
    return FALSE;
  p++;
  while (*p != '\0') {
    if (*p == '\\') {
      p++;
      if (*p == '\0')
        return FALSE;
    } else if (*p == '"') {
      *inout_p = p + 1;
      return TRUE;
    }
    p++;
  }
  return FALSE;
}

static gboolean
skip_json_value (const gchar **inout_p)
{
  const gchar *p = skip_json_ws (*inout_p);
  if (p == NULL)
    return FALSE;
  if (*p == '"')
    return skip_json_string_value (inout_p);
  if (*p == '{' || *p == '[') {
    gchar open = *p;
    gchar close = open == '{' ? '}' : ']';
    guint depth = 1;
    p++;
    while (*p != '\0') {
      if (*p == '"') {
        const gchar *string = p;
        if (!skip_json_string_value (&string))
          return FALSE;
        p = string;
        continue;
      }
      if (*p == open)
        depth++;
      else if (*p == close) {
        depth--;
        if (depth == 0) {
          *inout_p = p + 1;
          return TRUE;
        }
      }
      p++;
    }
    return FALSE;
  }
  while (*p != '\0' && *p != ',' && *p != '}' && *p != ']')
    p++;
  *inout_p = p;
  return TRUE;
}

static gboolean
parse_readiness_json (const gchar *body, gchar **out_status, gchar **out_reason)
{
  if (body == NULL || out_status == NULL || out_reason == NULL)
    return FALSE;
  *out_status = NULL;
  *out_reason = NULL;

  const gchar *p = skip_json_ws (body);
  if (*p != '{')
    return FALSE;
  p++;

  g_autofree gchar *key = NULL;
  if (!parse_json_code_string (&p, &key) || g_strcmp0 (key, "status") != 0)
    return FALSE;
  p = skip_json_ws (p);
  if (*p != ':')
    return FALSE;
  p++;
  if (!parse_json_code_string (&p, out_status))
    return FALSE;

  p = skip_json_ws (p);
  while (*p == ',') {
    p++;
    g_clear_pointer (&key, g_free);
    if (!parse_json_code_string (&p, &key))
      return FALSE;
    p = skip_json_ws (p);
    if (*p != ':')
      return FALSE;
    p++;
    if (g_strcmp0 (key, "reason") == 0) {
      if (!parse_json_code_string (&p, out_reason))
        return FALSE;
    } else if (!skip_json_value (&p)) {
      return FALSE;
    }
    p = skip_json_ws (p);
  }

  if (*p != '}')
    return FALSE;
  p = skip_json_ws (p + 1);
  return *p == '\0';
}

static gboolean
readiness_reason_is_known (const gchar *reason)
{
  if (reason == NULL)
    return FALSE;
  return g_strcmp0 (reason, "delta_not_ready") == 0 ||
         g_strcmp0 (reason, "audit_degraded") == 0 ||
         g_strcmp0 (reason, "not_ready") == 0;
}

static const gchar *
readiness_reason_from_body (const gchar *body)
{
  g_autofree gchar *status = NULL;
  g_autofree gchar *reason = NULL;
  if (!parse_readiness_json (body, &status, &reason))
    return NULL;
  if (g_strcmp0 (status, "not_ready") != 0 ||
      !readiness_reason_is_known (reason))
    return NULL;
  if (g_strcmp0 (reason, "delta_not_ready") == 0)
    return "delta_not_ready";
  if (g_strcmp0 (reason, "audit_degraded") == 0)
    return "audit_degraded";
  if (g_strcmp0 (reason, "not_ready") == 0)
    return "not_ready";
  return NULL;
}

static int
run_status (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlOptions) opts = {
    .readiness = global_opts->readiness,
  };
  GOptionEntry entries[] = {
    {"daemon-url", 0, 0, G_OPTION_ARG_STRING, &opts.daemon_url,
     "Daemon URL", "URL"},
    {"timeout-ms", 0, 0, G_OPTION_ARG_STRING, &opts.timeout_ms_arg,
     "Daemon probe timeout in milliseconds", "N"},
    {"readiness", 0, 0, G_OPTION_ARG_NONE, &opts.readiness,
     "Report daemon readiness", NULL},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog daemon status");
  g_option_context_add_main_entries (context, entries, NULL);

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected status argument: %s\n", argv[1]);
    return 2;
  }

  /* Local status flags override borrowed top-level flags.  Keep both parser
   * destinations separate so GOptionContext never overwrites an owned default.
   * The resolver returns the only owned copy used below. */
  const gchar *daemon_url_arg = opts.daemon_url != NULL ? opts.daemon_url :
      global_opts->daemon_url;
  const gchar *timeout_ms_arg_input = opts.timeout_ms_arg != NULL ?
      opts.timeout_ms_arg : global_opts->timeout_ms_arg;
  g_autofree gchar *daemon_url = wyctl_resolve_string_option (daemon_url_arg,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (timeout_ms_arg_input,
          global_opts->settings, "default-timeout-ms");

  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }

  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }

  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }

  g_autofree gchar *uri =
      opts.readiness ? build_readyz_json_uri (daemon_url) :
      build_healthz_uri (daemon_url);
  guint status = 0;
  g_autofree gchar *body = NULL;
  int probe_rc = send_status_probe (global_opts, uri, timeout_ms, &status, &body, NULL);
  if (probe_rc == 2) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  if (probe_rc != 0) {
    g_printerr ("wyctl: daemon unavailable: %s\n", daemon_url);
    return 1;
  }

  if (status < 200 || status >= 300) {
    if (opts.readiness && status == 503) {
      const gchar *reason = readiness_reason_from_body (body);
      if (reason != NULL) {
        g_print ("status=not_ready reason=%s\n", reason);
        return 1;
      }
    }
    g_autofree gchar *code = body != NULL
        ? wyl_client_parse_remote_error_code (body, strlen (body)) : NULL;
    if (code != NULL)
      g_printerr ("wyctl: daemon unavailable: %s: %s\n", daemon_url, code);
    else
      g_printerr ("wyctl: daemon unavailable: %s\n", daemon_url);
    return 1;
  }

  if (opts.readiness) {
    g_autofree gchar *ready_status = NULL;
    g_autofree gchar *ready_reason = NULL;
    if (!parse_readiness_json (body, &ready_status, &ready_reason) ||
        g_strcmp0 (ready_status, "ready") != 0 || ready_reason != NULL) {
      g_printerr ("wyctl: daemon readiness failed\n");
      return 1;
    }
    g_print ("status=ready\n");
    return 0;
  }

  g_print ("ok\n");
  return 0;
}

static void
emit_token_file_diagnostic (WyctlTokenFileStatus status, const gchar *path)
{
  const gchar *fmt = wyctl_token_file_status_message (status);
  if (fmt == NULL) {
    g_printerr ("wyctl: unable to read access token file: %s\n",
        path != NULL ? path : "(null)");
    return;
  }
  if (status == WYCTL_TOKEN_FILE_MISSING_PATH) {
    g_printerr ("%s\n", fmt);
    return;
  }
  g_printerr (fmt, path != NULL ? path : "(null)");
  g_printerr ("\n");
}

static gboolean
token_paths_alias (const gchar *left, const gchar *right)
{
  if (left == NULL || right == NULL)
    return FALSE;
  g_autofree gchar *left_full = g_canonicalize_filename (left, NULL);
  g_autofree gchar *right_full = g_canonicalize_filename (right, NULL);
  if (g_strcmp0 (left_full, right_full) == 0)
    return TRUE;
  GStatBuf left_stat;
  GStatBuf right_stat;
  return g_stat (left_full, &left_stat) == 0
         && g_stat (right_full, &right_stat) == 0
         && left_stat.st_dev == right_stat.st_dev
         && left_stat.st_ino == right_stat.st_ino;
}

static int
load_access_token_file (const gchar *path, gchar **out_access_token)
{
  if (out_access_token == NULL)
    return 2;
  *out_access_token = NULL;

  /* Hand the path to the safety helper. The helper opens with
   * O_NOFOLLOW + O_CLOEXEC, fstat()s the resulting fd, checks owner
   * and mode bits against the calling euid, and only then reads
   * bytes from the same fd it validated. No daemon request is ever
   * sent on the failure path, because this function returns rc != 0
   * before any wyl_client_* call. */
  g_autofree gchar *raw = NULL;
  WyctlTokenFileStatus rc = wyctl_token_file_read (path, &raw);
  if (rc != WYCTL_TOKEN_FILE_OK) {
    emit_token_file_diagnostic (rc, path);
    return 2;
  }

  gsize size = strlen (raw);
  if (!normalize_access_token_file (raw, size)) {
    g_printerr ("wyctl: invalid access token file: %s\n",
        path != NULL ? path : "(null)");
    return 2;
  }

  *out_access_token = g_steal_pointer (&raw);
  return 0;
}

static int fact_remote_exit (WylClient *client, const gchar *command,
    wyrelog_error_t rc, const gchar *fallback_code);

static int
run_auth_credential_token (const WyctlOptions *global_opts, gint argc,
    gchar **argv, gboolean data_credential)
{
  const gchar *command = data_credential ? "auth data-token" : "auth service-token";
  g_auto (WyctlServiceTokenOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"credential-file", 0, 0, G_OPTION_ARG_STRING, &opts.credential_file,
     "Protected credential file", "PATH"},
    {"token-output", 0, 0, G_OPTION_ARG_STRING, &opts.token_output,
     "Protected access-token output path", "PATH"},
    {NULL}
  };
  g_autoptr (GOptionContext) context = g_option_context_new (command);
  g_autoptr (GError) error = NULL;
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Exit codes:\n"
      "  0: token exchange and protected token publication succeeded.\n"
      "  1: proxy, client setup, or token publication failed.\n"
      "  2: local arguments or credential document are invalid.\n"
      "  3: the daemon returned an invalid request or response.\n"
      "  4: the daemon denied the operation by policy.\n"
      "  5: transport or internal failure.\n"
      "  6: authentication failed or is required.");
  g_option_context_set_strict_posix (context, TRUE);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc != 1 || opts.credential_file == NULL
      || opts.credential_file[0] == '\0') {
    g_printerr ("wyctl: missing --credential-file\n");
    return 2;
  }
  if (opts.token_output == NULL || opts.token_output[0] == '\0') {
    g_printerr ("wyctl: missing --token-output\n");
    return 2;
  }
  g_autofree gchar *daemon_url = wyctl_resolve_string_option
        (global_opts->daemon_url, global_opts->settings, "daemon-url");
  if (daemon_url == NULL || !daemon_url_is_valid (daemon_url)
      || !(data_credential ? wyl_client_human_url_is_allowed (daemon_url,
      global_opts->allow_remote_http || g_strcmp0 (global_opts->remote_tls, "off") == 0)
      : wyl_client_secret_url_is_canonical_literal_loopback (daemon_url))) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  g_autofree gchar *raw = NULL;
  WyctlTokenFileStatus file_status = wyctl_token_file_read
        (opts.credential_file, &raw);
  if (file_status != WYCTL_TOKEN_FILE_OK) {
    g_printerr ("wyctl: unable to read %s credential file: %s\n",
        data_credential ? "data" : "service", opts.credential_file);
    return 2;
  }
  g_auto (WyctlSensitiveText) credential_secret = { 0 };
  g_autofree gchar *credential_id = NULL;
  wyrelog_error_t decode_rc = data_credential
      ? wyctl_data_credential_document_decode (raw, strlen (raw), &credential_id, &credential_secret)
      : wyctl_publication_credential_document_decode (raw, strlen (raw), &credential_id, &credential_secret);
  if (decode_rc != WYRELOG_E_OK) {
    wyctl_token_file_free_sensitive (g_steal_pointer (&raw), 0);
    g_printerr ("wyctl: invalid %s credential file\n", data_credential ? "data" : "service");
    return 2;
  }
  wyctl_token_file_free_sensitive (g_steal_pointer (&raw), 0);
  WylClientSensitiveText exchange_secret = {
    .text = credential_secret.text,
    .len = credential_secret.len,
  };
  WylClientServiceTokenRequest request = {
    .credential_id = credential_id,
    .credential_secret = &exchange_secret,
  };
  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK) {
    wyctl_sensitive_text_clear (&credential_secret);
    g_printerr ("wyctl: %s failed\n", command);
    return 1;
  }
  guint timeout_ms = 0;
  g_autofree gchar *timeout_arg = wyctl_resolve_uint_option_as_string
        (global_opts->timeout_ms_arg, global_opts->settings,
          "default-timeout-ms");
  if (!parse_timeout_ms (timeout_arg, &timeout_ms)) {
    wyctl_sensitive_text_clear (&credential_secret);
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);
  g_auto (WylClientServiceTokenResult) result = { 0 };
  wyrelog_error_t rc = data_credential ? wyl_client_data_token_exchange (client, &request, &result)
      : wyl_client_service_token_exchange (client, &request, &result);
  wyctl_sensitive_text_clear (&credential_secret);
  if (rc != WYRELOG_E_OK)
    return fact_remote_exit (client, command, rc,
               "service_token_exchange_failed");
  WyctlTokenFileStatus output_status = wyctl_token_file_write_protected
        (opts.token_output, result.access_token.text, result.access_token.len);
  if (output_status != WYCTL_TOKEN_FILE_OK) {
    g_printerr ("wyctl: unable to publish access token: %s\n",
        opts.token_output);
    if (output_status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS)
      g_printerr ("wyctl: an incomplete file remains at %s; delete it\n",
          opts.token_output);
    return 1;
  }
  return 0;
}

static gboolean parse_guard_options (const gchar *timestamp_arg,
    const gchar *loc_class, const gchar *risk_arg, gint64 *out_timestamp,
    gint64 *out_risk);

static int
run_policy_decide_request (const WyctlOptions *global_opts,
    const WyctlPolicyOptions *policy_opts, const WyctlPolicyGuard *guard,
    const gchar *access_token, const gchar *command,
    WylClientDecision **out_result)
{
  if (out_result == NULL)
    return 2;
  *out_result = NULL;

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");

  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }

  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }

  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK ||
      wyl_client_set_bearer_credentials (client, access_token,
      WYL_TENANT_DEFAULT) != WYRELOG_E_OK) {
    g_printerr ("wyctl: invalid policy credentials\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);

  g_autoptr (WylClientDecision) result = NULL;
  wyrelog_error_t rc = guard->present
      ? wyl_client_decide_with_guard_context_ex (client, policy_opts->user,
          policy_opts->permission, policy_opts->resource, guard->timestamp,
          policy_opts->guard_loc_class, guard->risk, &result)
      : wyl_client_decide_ex (client, policy_opts->user,
          policy_opts->permission, policy_opts->resource, &result);
  if (rc != WYRELOG_E_OK) {
    g_autofree gchar *command_name = g_strdup_printf ("policy %s", command);
    return fact_remote_exit (client, command_name, rc,
               "decision_request_failed");
  }

  *out_result = g_steal_pointer (&result);
  return 0;
}

static int
run_policy_check (const WyctlOptions *global_opts,
    const WyctlPolicyOptions *policy_opts, const WyctlPolicyGuard *guard,
    const gchar *access_token)
{
  g_autoptr (WylClientDecision) result = NULL;
  int rc = run_policy_decide_request (global_opts, policy_opts, guard,
          access_token, "check", &result);
  if (rc != 0)
    return rc;

  gint decision = wyl_client_decision_get_decision (result);
  if (decision == WYL_DECISION_ALLOW) {
    g_print ("allow\n");
    return 0;
  }

  g_print ("deny\n");
  return 1;
}

static int
run_policy_explain (const WyctlOptions *global_opts,
    const WyctlPolicyOptions *policy_opts, const WyctlPolicyGuard *guard,
    const gchar *access_token)
{
  g_autoptr (WylClientDecision) result = NULL;
  int rc = run_policy_decide_request (global_opts, policy_opts, guard,
          access_token, "explain", &result);
  if (rc != 0)
    return rc;

  gint decision = wyl_client_decision_get_decision (result);
  if (decision == WYL_DECISION_ALLOW) {
    g_print ("allow\n");
    return 0;
  }

  g_print ("deny\n");
  const gchar *deny_reason = wyl_client_decision_get_deny_reason (result);
  const gchar *deny_origin = wyl_client_decision_get_deny_origin (result);
  /* #1320: armed/3 arms a guard-catalogue permission from the request guard
   * alone, so for one of those not_armed means the guard was absent or
   * unmet, never that an operator has yet to arm it. */
  if (wyl_perm_arm_rule_lookup (policy_opts->permission) != NULL
      && g_strcmp0 (deny_reason, "not_armed") == 0) {
    deny_reason = "guard_unsatisfied";
    deny_origin = "request_guard";
    if (!guard->present)
      g_printerr ("wyctl: %s is decided by the request guard; pass "
          "--guard-timestamp, --guard-loc-class and --guard-risk to evaluate "
          "it as a route does\n", policy_opts->permission);
  }
  if (deny_reason != NULL)
    g_print ("reason=%s\n", deny_reason);
  if (deny_origin != NULL)
    g_print ("origin=%s\n", deny_origin);
  return 0;
}

static int
run_policy_decision_command (const WyctlOptions *global_opts,
    const gchar *command, gint argc, gchar **argv)
{
  g_auto (WyctlPolicyOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"user", 0, 0, G_OPTION_ARG_STRING, &opts.user, "Decision user", "USER"},
    {"permission", 0, 0, G_OPTION_ARG_STRING, &opts.permission,
     "Decision permission", "PERMISSION"},
    {"resource", 0, 0, G_OPTION_ARG_STRING, &opts.resource,
     "Decision resource", "RESOURCE"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING, &opts.guard_timestamp_arg,
     "Request guard timestamp, as a route sends it", "UNIX_SECONDS"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Request guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Request guard risk score (0..100)", "RISK"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autofree gchar *summary = g_strdup_printf ("- wyrelog policy %s", command);
  g_autoptr (GOptionContext) context = g_option_context_new (summary);
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Guard-catalogue permissions such as wr.audit.read and wr.policy.write\n"
      "are decided by the request guard, not by an armed state.  Pass all\n"
      "three --guard-* options to evaluate one as a route does; without them\n"
      "the decision carries no guard and explain reports\n"
      "reason=guard_unsatisfied.\n"
      "\n"
      "Exit codes:\n"
      "  0: request succeeded (explain may report a valid deny).\n"
      "  1: policy check returned deny, or proxy setup failed.\n"
      "  2: local arguments or credentials are invalid.\n"
      "  3: the daemon returned an invalid request or response.\n"
      "  4: the daemon denied the request by policy.\n"
      "  5: transport or internal failure.\n"
      "  6: authentication failed or is required.");

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected policy %s argument: %s\n", command, argv[1]);
    return 2;
  }

  if (opts.user == NULL || opts.user[0] == '\0') {
    g_printerr ("wyctl: missing --user\n");
    return 2;
  }
  if (opts.permission == NULL || opts.permission[0] == '\0') {
    g_printerr ("wyctl: missing --permission\n");
    return 2;
  }
  if (opts.resource == NULL || opts.resource[0] == '\0') {
    g_printerr ("wyctl: missing --resource\n");
    return 2;
  }
  guint guard_given = (opts.guard_timestamp_arg != NULL)
      + (opts.guard_loc_class != NULL) + (opts.guard_risk_arg != NULL);
  if (guard_given != 0 && guard_given != 3) {
    g_printerr ("wyctl: --guard-timestamp, --guard-loc-class and --guard-risk "
        "must be given together\n");
    return 2;
  }
  WyctlPolicyGuard guard = { 0 };
  if (guard_given == 3) {
    if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
        opts.guard_risk_arg, &guard.timestamp, &guard.risk))
      return 2;
    guard.present = TRUE;
  }
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  g_autofree gchar *access_token = NULL;
  int token_rc = load_access_token_file (access_token_file, &access_token);
  if (token_rc != 0)
    return token_rc;

  if (g_strcmp0 (command, "check") == 0)
    return run_policy_check (global_opts, &opts, &guard, access_token);
  if (g_strcmp0 (command, "explain") == 0)
    return run_policy_explain (global_opts, &opts, &guard, access_token);

  g_printerr ("wyctl: policy %s is not implemented\n", command);
  return 3;
}

/* Whether a failed request's outcome is unknown: no readable answer (a
 * transport failure, which a timeout is, or a success status whose body
 * could not be read) or a server error, which may follow a commit.  The
 * daemon may then have applied the change, so mutating commands say how to
 * find out (#1324, #1332). */
static gboolean
wyctl_remote_outcome_unknown (WylClient *client, wyrelog_error_t rc)
{
  guint status = wyl_client_get_last_http_status (client);
  return (rc == WYRELOG_E_IO && (status == 0 || status / 100 == 2))
         || status / 100 == 5;
}

/* Whether a failed request may have reached the daemon: it answered, or the
 * transport failed after the request was handed to it.  A request the client
 * refused locally never left. */
static gboolean
wyctl_remote_request_sent (WylClient *client, wyrelog_error_t rc)
{
  return rc == WYRELOG_E_IO || wyl_client_get_last_http_status (client) != 0;
}

/* The keyed service changes repeat safely only with the id they first sent,
 * which wyctl may have minted, so name it on any failure the daemon could
 * have seen (#1332). */
static void
wyctl_print_service_request_id (WylClient *client, wyrelog_error_t rc,
    const gchar *command, const gchar *request_id)
{
  if (rc != WYRELOG_E_OK && wyctl_remote_request_sent (client, rc))
    g_printerr ("wyctl: %s request_id=%s\n", command, request_id);
}

/*
 * Report a policy mutation's outcome.  The exit status depends only on the
 * client's error class, as it always has; the message names the daemon's
 * own error code when the response carried one (#1323), so an
 * authorization refusal (policy_denied), a tenant refusal and a refused
 * mutation are told apart.  The fixed per-class string remains the fallback
 * whenever no code is available: a refusal made locally, a transport
 * failure, a body without a parseable code, or a code the client withheld
 * because it contained a credential.
 */
static int
policy_mutation_exit (WylClient *client, const gchar *command,
    wyrelog_error_t rc)
{
  if (rc == WYRELOG_E_OK) {
    g_print ("ok\n");
    return 0;
  }

  const gchar *fallback = "policy_mutation_failed";
  int exit_code = 5;
  if (rc == WYRELOG_E_INVALID) {
    fallback = "invalid_policy_mutation";
    exit_code = 3;
  } else if (rc == WYRELOG_E_AUTH) {
    fallback = "policy_auth_required";
    exit_code = 6;
  } else if (rc == WYRELOG_E_POLICY) {
    fallback = "policy_mutation_denied";
    exit_code = 4;
  }
  g_autofree gchar *code = wyl_client_dup_last_error_code (client);
  g_printerr ("wyctl: policy %s failed: %s\n", command,
      code != NULL ? code : fallback);
  /* No answer, a success status with an unread body, or a server error:
   * the daemon may have applied the change (#1324).  The same test as the
   * graph seal and fact forget hints. */
  if (wyctl_remote_outcome_unknown (client, rc)) {
    if (g_strcmp0 (command, "permission-transition") == 0)
      g_printerr ("wyctl: the transition outcome is unknown; the subject's "
          "`wyctl policy explain` shows whether the permission is armed, "
          "and repeating an applied transition fails with "
          "invalid_policy_mutation\n");
    else
      g_printerr ("wyctl: the policy %s outcome is unknown; repeating the "
          "same command is safe\n", command);
  }
  return exit_code;
}

static int
run_policy_permission_mutation_command (const WyctlOptions *global_opts,
    const gchar *command, gint argc, gchar **argv)
{
  g_auto (WyctlPolicyPermissionOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Mutation subject", "SUBJECT_ID"},
    {"perm", 0, 0, G_OPTION_ARG_STRING, &opts.perm,
     "Mutation permission", "PERMISSION_ID"},
    {"scope", 0, 0, G_OPTION_ARG_STRING, &opts.scope,
     "Mutation scope", "SCOPE_ID"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  /* Only a transition names an event, so grant and revoke reject --event. */
  GOptionEntry transition_entries[] = {
    {"event", 0, 0, G_OPTION_ARG_STRING, &opts.event,
     "Permission state event: grant, revoke, trigger, complete, reset, or "
     "expire", "EVENT"},
    {NULL}
  };
  gboolean transition = g_strcmp0 (command, "permission-transition") == 0;
  g_autoptr (GError) error = NULL;
  g_autofree gchar *summary = g_strdup_printf ("- wyrelog policy %s", command);
  g_autoptr (GOptionContext) context = g_option_context_new (summary);
  g_option_context_add_main_entries (context, entries, NULL);
  if (transition)
    g_option_context_add_main_entries (context, transition_entries, NULL);
  /* #1237: a direct grant records the permission but leaves it dormant; a
   * guarded route only honours it once armed. */
  if (g_strcmp0 (command, "permission-grant") == 0)
    g_option_context_set_description (context,
        "A granted permission stays dormant until it is armed:\n"
        "  wyctl policy permission-transition --event grant ...\n"
        "`wyctl policy explain` reports reason=not_armed until then.");
  else if (transition)
    g_option_context_set_description (context,
        "Moves the permission's state for SUBJECT at SCOPE through its state\n"
        "machine.  --event grant arms a granted permission.  grant and reset,\n"
        "the events that arm, require an MFA-verified session (exit 4).  A\n"
        "transition the state machine refuses, such as a second grant of an\n"
        "armed permission, exits 3; `wyctl policy explain` shows the state.\n"
        "Guard-catalogue permissions such as wr.audit.read and wr.policy.write\n"
        "have no armed state: the request guard decides them, and a transition\n"
        "for one exits 3 with permission_not_armable.");

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected policy %s argument: %s\n", command, argv[1]);
    return 2;
  }

  if (opts.subject == NULL || opts.subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (opts.perm == NULL || opts.perm[0] == '\0') {
    g_printerr ("wyctl: missing --perm\n");
    return 2;
  }
  if (opts.scope == NULL || opts.scope[0] == '\0') {
    g_printerr ("wyctl: missing --scope\n");
    return 2;
  }
  if (transition && (opts.event == NULL || opts.event[0] == '\0')) {
    g_printerr ("wyctl: missing --event\n");
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }

  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }

  gint64 guard_timestamp = 0;
  if (!parse_nonnegative_int64 (opts.guard_timestamp_arg, &guard_timestamp)) {
    g_printerr ("wyctl: invalid --guard-timestamp\n");
    return 2;
  }
  if (opts.guard_loc_class == NULL ||
      !wyl_guard_loc_class_is_valid (opts.guard_loc_class)) {
    g_printerr ("wyctl: invalid --guard-loc-class\n");
    return 2;
  }
  gint64 guard_risk = 0;
  if (!parse_nonnegative_int64 (opts.guard_risk_arg, &guard_risk) ||
      guard_risk > 100) {
    g_printerr ("wyctl: invalid --guard-risk\n");
    return 2;
  }

  g_autofree gchar *access_token = NULL;
  int token_rc = load_access_token_file (access_token_file, &access_token);
  if (token_rc != 0)
    return token_rc;

  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK ||
      wyl_client_set_bearer_credentials (client, access_token,
      WYL_TENANT_DEFAULT) != WYRELOG_E_OK) {
    g_printerr ("wyctl: invalid policy credentials\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);

  wyrelog_error_t rc = WYRELOG_E_INVALID;
  if (g_strcmp0 (command, "permission-grant") == 0) {
    rc = wyl_client_policy_permission_grant (client, opts.subject, opts.perm,
            opts.scope, guard_timestamp, opts.guard_loc_class, guard_risk);
  } else if (g_strcmp0 (command, "permission-revoke") == 0) {
    rc = wyl_client_policy_permission_revoke (client, opts.subject, opts.perm,
            opts.scope, guard_timestamp, opts.guard_loc_class, guard_risk);
  } else if (transition) {
    rc = wyl_client_policy_permission_transition (client, opts.subject,
            opts.perm, opts.scope, opts.event, guard_timestamp,
            opts.guard_loc_class, guard_risk);
  } else {
    g_printerr ("wyctl: policy %s is not implemented\n", command);
    return 3;
  }

  return policy_mutation_exit (client, command, rc);
}

static int
run_policy_role_mutation_command (const WyctlOptions *global_opts,
    const gchar *command, gint argc, gchar **argv)
{
  g_auto (WyctlPolicyRoleOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Mutation subject", "SUBJECT_ID"},
    {"role", 0, 0, G_OPTION_ARG_STRING, &opts.role,
     "Mutation role", "ROLE_ID"},
    {"scope", 0, 0, G_OPTION_ARG_STRING, &opts.scope,
     "Mutation scope", "SCOPE_ID"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autofree gchar *summary = g_strdup_printf ("- wyrelog policy %s", command);
  g_autoptr (GOptionContext) context = g_option_context_new (summary);
  g_option_context_add_main_entries (context, entries, NULL);

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected policy %s argument: %s\n", command, argv[1]);
    return 2;
  }

  if (opts.subject == NULL || opts.subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (opts.role == NULL || opts.role[0] == '\0') {
    g_printerr ("wyctl: missing --role\n");
    return 2;
  }
  if (opts.scope == NULL || opts.scope[0] == '\0') {
    g_printerr ("wyctl: missing --scope\n");
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }

  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }

  gint64 guard_timestamp = 0;
  if (!parse_nonnegative_int64 (opts.guard_timestamp_arg, &guard_timestamp)) {
    g_printerr ("wyctl: invalid --guard-timestamp\n");
    return 2;
  }
  if (opts.guard_loc_class == NULL ||
      !wyl_guard_loc_class_is_valid (opts.guard_loc_class)) {
    g_printerr ("wyctl: invalid --guard-loc-class\n");
    return 2;
  }
  gint64 guard_risk = 0;
  if (!parse_nonnegative_int64 (opts.guard_risk_arg, &guard_risk) ||
      guard_risk > 100) {
    g_printerr ("wyctl: invalid --guard-risk\n");
    return 2;
  }

  g_autofree gchar *access_token = NULL;
  int token_rc = load_access_token_file (access_token_file, &access_token);
  if (token_rc != 0)
    return token_rc;

  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK ||
      wyl_client_set_bearer_credentials (client, access_token,
      WYL_TENANT_DEFAULT) != WYRELOG_E_OK) {
    g_printerr ("wyctl: invalid policy credentials\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);

  wyrelog_error_t rc = WYRELOG_E_INVALID;
  if (g_strcmp0 (command, "role-grant") == 0) {
    rc = wyl_client_policy_role_grant (client, opts.subject, opts.role,
            opts.scope, guard_timestamp, opts.guard_loc_class, guard_risk);
  } else if (g_strcmp0 (command, "role-revoke") == 0) {
    rc = wyl_client_policy_role_revoke (client, opts.subject, opts.role,
            opts.scope, guard_timestamp, opts.guard_loc_class, guard_risk);
  } else {
    g_printerr ("wyctl: policy %s is not implemented\n", command);
    return 3;
  }

  return policy_mutation_exit (client, command, rc);
}

static int
run_policy (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing policy command\n");
    return 2;
  }

  if (g_strcmp0 (argv[1], "check") == 0 || g_strcmp0 (argv[1], "explain") == 0)
    return run_policy_decision_command (global_opts, argv[1], argc - 1,
               argv + 1);
  if (g_strcmp0 (argv[1], "permission-grant") == 0 ||
      g_strcmp0 (argv[1], "permission-revoke") == 0 ||
      g_strcmp0 (argv[1], "permission-transition") == 0)
    return run_policy_permission_mutation_command (global_opts, argv[1],
               argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "role-grant") == 0 ||
      g_strcmp0 (argv[1], "role-revoke") == 0)
    return run_policy_role_mutation_command (global_opts, argv[1],
               argc - 1, argv + 1);

  g_printerr ("wyctl: unknown policy command: %s\n", argv[1]);
  return 2;
}

static gboolean
parse_guard_options (const gchar *timestamp_arg, const gchar *loc_class,
    const gchar *risk_arg, gint64 *out_timestamp, gint64 *out_risk)
{
  if (!parse_nonnegative_int64 (timestamp_arg, out_timestamp)) {
    g_printerr ("wyctl: invalid --guard-timestamp\n");
    return FALSE;
  }
  if (loc_class == NULL || !wyl_guard_loc_class_is_valid (loc_class)) {
    g_printerr ("wyctl: invalid --guard-loc-class\n");
    return FALSE;
  }
  if (!parse_nonnegative_int64 (risk_arg, out_risk) || *out_risk > 100) {
    g_printerr ("wyctl: invalid --guard-risk\n");
    return FALSE;
  }
  return TRUE;
}

/* Build the bearer-authenticated WylClient used by the fact / graph /
 * datalog subcommands. All values are already resolved against
 * GSettings by the caller, so this helper does no fallback lookup. */
static int
create_fact_client (const WyctlOptions *global_opts, const gchar *daemon_url, const gchar *timeout_ms_arg,
    const gchar *tenant, const gchar *access_token_file, WylClient **out_client)
{
  if (out_client == NULL)
    return 2;
  *out_client = NULL;
  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  if (tenant == NULL || tenant[0] == '\0') {
    g_printerr ("wyctl: missing --tenant\n");
    return 2;
  }

  g_autofree gchar *access_token = NULL;
  int token_rc = load_access_token_file (access_token_file, &access_token);
  if (token_rc != 0)
    return token_rc;

  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK ||
      wyl_client_set_bearer_credentials (client, access_token, tenant)
      != WYRELOG_E_OK) {
    g_printerr ("wyctl: invalid fact credentials\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);
  *out_client = g_steal_pointer (&client);
  return 0;
}

/* Management bearer sessions are always rooted in the sole resolver tenant;
 * credential commands carry their independently selected target tenant in the
 * route-specific request. Keep the target presence check here so existing CLI
 * diagnostics remain stable without binding authentication to that target. */
static int
create_management_client (const WyctlOptions *global_opts, const gchar *daemon_url,
    const gchar *timeout_ms_arg, const gchar *target_tenant,
    const gchar *access_token_file, WylClient **out_client)
{
  if (target_tenant == NULL || target_tenant[0] == '\0') {
    g_printerr ("wyctl: missing --tenant\n");
    return 2;
  }
  return create_fact_client (global_opts, daemon_url, timeout_ms_arg, WYL_TENANT_DEFAULT,
             access_token_file, out_client);
}

static gboolean
service_principal_tenant_is_supported (const gchar *tenant)
{
  if (tenant == NULL || g_strcmp0 (tenant, WYL_TENANT_DEFAULT) == 0)
    return TRUE;
  g_printerr ("wyctl: service-principal --tenant must be %s\n",
      WYL_TENANT_DEFAULT);
  return FALSE;
}

static int
fact_remote_exit (WylClient *client, const gchar *command,
    wyrelog_error_t rc, const gchar *fallback_code)
{
  if (rc == WYRELOG_E_OK)
    return 0;
  g_autofree gchar *code = client != NULL ?
      wyl_client_dup_last_error_code (client) : NULL;
  const gchar *shown = code != NULL ? code : fallback_code;
  if (shown == NULL)
    shown = "failed";
  g_printerr ("wyctl: %s failed: %s\n", command, shown);
  if (g_strcmp0 (shown, "tls_certificate_verification_failed") == 0)
    g_printerr ("wyctl: for a private CA or self-signed server, use --remote-ca-file with its trust anchor\n");
  guint status = client != NULL ? wyl_client_get_last_http_status (client) : 0;
  /* The generic decision/audit sender preserves its IO return contract.
   * Use its HTTP status while retaining explicit mappings from other APIs. */
  if (rc == WYRELOG_E_IO) {
    if (status == 400)
      return 3;
    if (status == 401)
      return 6;
    if (status == 403 || status == 409)
      return 4;
  }
  if (rc == WYRELOG_E_AUTH && status == 403
      && g_strcmp0 (code, "service_token_denied") == 0)
    return 4;
  if (rc == WYRELOG_E_INVALID)
    return status == 0 ? 2 : 3;
  if (rc == WYRELOG_E_IO && status >= 200 && status < 300
      && wyl_client_last_response_is_complete (client))
    return 3;
  if (rc == WYRELOG_E_AUTH)
    return 6;
  if (rc == WYRELOG_E_POLICY)
    return 4;
  return 5;
}

static int
run_graph_create (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlGraphOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog graph create");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected graph create argument: %s\n", argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (graph == NULL || graph[0] == '\0') {
    g_printerr ("wyctl: missing --graph\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  wyrelog_error_t rc = wyl_client_graph_create (client, tenant,
          graph, guard_timestamp, opts.guard_loc_class, guard_risk);
  int exit_rc = fact_remote_exit (client, "graph create", rc,
          "graph_create_failed");
  /* An identical repeat resumes an interrupted create (#1332). */
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the graph create outcome is unknown; repeating the "
        "same command is safe and finishes an interrupted create, "
        "graph_exists then means the graph exists, and `wyctl graph list "
        "--tenant %s` shows it\n", tenant);
  if (exit_rc == 0)
    g_print ("ok\n");
  return exit_rc;
}

static int
run_graph_list (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlGraphOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- list the tenant's graphs");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Prints one \"graph=<graph> sealed=<bool> schema_version=<n>\" line per\n"
      "graph.\n"
      "\n"
      "Exit codes:\n"
      "  0: the graphs were listed.\n"
      "  2: local arguments, credentials or proxy settings are invalid.\n"
      "  3: the daemon rejected the request as invalid.\n"
      "  4: the daemon denied the request by policy.\n"
      "  5: transport, internal or unreadable-response failure.\n"
      "  6: authentication failed or is required.");
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected graph list argument: %s\n", argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc == 1 ? 2 : client_rc;
  g_auto (WylClientGraphList) graphs = { 0 };
  wyrelog_error_t rc = wyl_client_graph_list (client, tenant, guard_timestamp,
          opts.guard_loc_class, guard_risk, &graphs);
  int exit_rc = fact_remote_exit (client, "graph list", rc,
          "graph_list_failed");
  if (exit_rc != 0)
    return exit_rc;
  for (gsize i = 0; i < graphs.len; i++) {
    g_autofree gchar *graph_id = g_uri_escape_string (graphs.items[i].graph_id,
            NULL, TRUE);
    g_print ("graph=%s sealed=%s schema_version=%u\n", graph_id,
        graphs.items[i].sealed ? "true" : "false",
        (guint) graphs.items[i].schema_version);
  }
  return 0;
}

/* Seal one graph.  It cannot be undone, so the target must be typed on the
 * command line: --confirm, --tenant and --graph are checked before any file
 * is read or request is sent, and the tenant and graph never fall back to
 * the configured defaults. */
static int
run_graph_seal (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlGraphSealOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Tenant (required; no configured default)", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph,
     "Graph (required; no configured default)", "GRAPH"},
    {"confirm", 0, 0, G_OPTION_ARG_NONE, &opts.confirm,
     "Confirm the irreversible seal", NULL},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- seal one graph against further writes");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "A sealed graph stays queryable but refuses append, retract, update and\n"
      "forget.\n"
      "The seal cannot be undone.\n"
      "\n"
      "Exit codes:\n"
      "  0: the graph is sealed.\n"
      "  2: local arguments, credentials or proxy settings are invalid;\n"
      "     nothing was sent.\n"
      "  3: the daemon rejected the request as invalid.\n"
      "  4: the daemon denied the request by policy.\n"
      "  5: missing graph; busy, transport, internal or unreadable-response\n"
      "     failure.  Without a readable answer the outcome is unknown;\n"
      "     `wyctl graph list` shows whether the graph is sealed.\n"
      "  6: authentication failed or is required.");
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected graph seal argument: %s\n", argv[1]);
    return 2;
  }
  if (!opts.confirm) {
    g_printerr ("wyctl: graph seal cannot be undone; pass --confirm\n");
    return 2;
  }
  if (opts.tenant == NULL || opts.tenant[0] == '\0' || opts.graph == NULL
      || opts.graph[0] == '\0') {
    g_printerr ("wyctl: graph seal needs --tenant and --graph on the command "
        "line\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, opts.tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc == 1 ? 2 : client_rc;
  wyrelog_error_t rc = wyl_client_graph_seal (client, opts.tenant, opts.graph,
          guard_timestamp, opts.guard_loc_class, guard_risk);
  int exit_rc = fact_remote_exit (client, "graph seal", rc,
          "graph_seal_failed");
  g_autofree gchar *tenant = g_uri_escape_string (opts.tenant, NULL, TRUE);
  g_autofree gchar *graph = g_uri_escape_string (opts.graph, NULL, TRUE);
  if (exit_rc == 0) {
    g_print ("tenant=%s graph=%s sealed=true\n", tenant, graph);
    return 0;
  }
  if (wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the seal outcome is unknown; `wyctl graph list` "
        "shows whether the graph is sealed\n");
  return exit_rc;
}

/* Reconcile one graph a forced restore clear left behind, so a restore can
 * begin again.  The graph ends sealed, the state it already has or which the
 * force meant, so there is no --confirm; the target is still typed on the
 * command line and never falls back to the configured defaults.  The bearer
 * is a __wr_default session. */
static int
run_graph_reconcile (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlGraphSealOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Tenant (required; no configured default)", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph,
     "Graph (required; no configured default)", "GRAPH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- reconcile a graph left by a forced restore "
          "clear");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Seals a graph left degraded, or folds a sealed graph's leftover\n"
      "write-ahead state, so a restore can begin again.  Needs wr.sys.admin\n"
      "at __wr_default.\n"
      "\n"
      "Exit codes:\n"
      "  0: the graph is sealed and reconciled.\n"
      "  2: local arguments, credentials or proxy settings are invalid;\n"
      "     nothing was sent.\n"
      "  3: the daemon rejected the request as invalid.\n"
      "  4: the daemon denied the request, will not reconcile the graph, or\n"
      "     a restore of the graph is pending.  The graph's lifecycle state\n"
      "     did not change, but a sealed graph's main may have absorbed its\n"
      "     write-ahead rows.\n"
      "  5: missing graph; busy, transport, internal or unreadable-response\n"
      "     failure.  Without a readable answer the outcome is unknown;\n"
      "     repeating the command is safe.\n"
      "  6: authentication failed or is required.");
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected graph reconcile argument: %s\n", argv[1]);
    return 2;
  }
  if (opts.tenant == NULL || opts.tenant[0] == '\0' || opts.graph == NULL
      || opts.graph[0] == '\0') {
    g_printerr ("wyctl: graph reconcile needs --tenant and --graph on the "
        "command line\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url,
          timeout_ms_arg, opts.tenant, access_token_file, &client);
  if (client_rc != 0)
    return client_rc == 1 ? 2 : client_rc;
  wyrelog_error_t rc = wyl_client_graph_reconcile (client, opts.tenant,
          opts.graph, guard_timestamp, opts.guard_loc_class, guard_risk);
  /* A pending restore is a definite refusal like any other 409. */
  int exit_rc = fact_remote_exit (client, "graph reconcile",
          rc == WYRELOG_E_CONFLICT ? WYRELOG_E_POLICY : rc,
          "graph_reconcile_failed");
  g_autofree gchar *tenant = g_uri_escape_string (opts.tenant, NULL, TRUE);
  g_autofree gchar *graph = g_uri_escape_string (opts.graph, NULL, TRUE);
  if (exit_rc == 0) {
    g_print ("tenant=%s graph=%s sealed=true\n", tenant, graph);
    return 0;
  }
  /* Unlike the seal, only an IO failure leaves the outcome unknown: this
   * handler answers 503 graph_mutation_unavailable only when nothing durable
   * happened, and turns a busy failure after a durable change into a 500. */
  if (rc == WYRELOG_E_IO && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the reconcile outcome is unknown; repeating "
        "`wyctl graph reconcile` is safe\n");
  return exit_rc;
}

static int
run_graph (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing graph command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "create") == 0)
    return run_graph_create (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "list") == 0)
    return run_graph_list (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "seal") == 0)
    return run_graph_seal (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "reconcile") == 0)
    return run_graph_reconcile (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown graph command: %s\n", argv[1]);
  return 2;
}

static void
client_fact_columns_clear (WylClientFactColumn *columns, gsize n_columns)
{
  for (gsize i = 0; i < n_columns; i++) {
    g_free ((gchar *) columns[i].name);
    g_free ((gchar *) columns[i].type);
  }
  g_free (columns);
}

static gboolean
parse_columns_arg (const gchar *raw, WylClientFactColumn **out_columns,
    gsize *out_n_columns)
{
  if (out_columns == NULL || out_n_columns == NULL || raw == NULL ||
      raw[0] == '\0')
    return FALSE;
  *out_columns = NULL;
  *out_n_columns = 0;
  g_auto (GStrv) entries = g_strsplit (raw, ",", -1);
  g_autoptr (GArray) cols = g_array_new (FALSE, TRUE,
          sizeof (WylClientFactColumn));
  for (gsize i = 0; entries[i] != NULL; i++) {
    if (entries[i][0] == '\0')
      return FALSE;
    gchar *sep = strchr (entries[i], ':');
    if (sep == NULL || sep == entries[i] || sep[1] == '\0' ||
        strchr (sep + 1, ':') != NULL)
      return FALSE;
    *sep = '\0';
    WylClientFactColumn col = {
      .name = g_strdup (entries[i]),
      .type = g_strdup (sep + 1),
      .nullable = FALSE,
      .visible = TRUE,
    };
    g_array_append_val (cols, col);
  }
  if (cols->len == 0)
    return FALSE;
  *out_n_columns = cols->len;
  *out_columns = (WylClientFactColumn *) g_array_free (g_steal_pointer (&cols),
          FALSE);
  return TRUE;
}

static int
run_fact_schema_register (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlFactSchemaOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"namespace", 0, 0, G_OPTION_ARG_STRING, &opts.namespace_id, "Namespace",
     "NS"},
    {"relation", 0, 0, G_OPTION_ARG_STRING, &opts.relation, "Relation",
     "REL"},
    {"schema-version", 0, 0, G_OPTION_ARG_STRING, &opts.schema_version_arg,
     "Positive version for the relation's first schema registration; later "
     "schema evolution is not supported", "N"},
    {"columns", 0, 0, G_OPTION_ARG_STRING, &opts.columns_arg,
     "Columns as name:type,...", "COLUMNS"},
    {"max-rows", 0, 0, G_OPTION_ARG_STRING, &opts.max_rows_arg,
     "Maximum rows authorized for the default relation query", "N"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog fact schema register");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact schema register argument: %s\n",
        argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (graph == NULL || graph[0] == '\0' || opts.namespace_id == NULL
      || opts.namespace_id[0] == '\0' || opts.relation == NULL ||
      opts.relation[0] == '\0') {
    g_printerr ("wyctl: missing fact schema target option\n");
    return 2;
  }
  guint32 schema_version = 0;
  if (!parse_positive_uint32 (opts.schema_version_arg, &schema_version)) {
    g_printerr ("wyctl: invalid --schema-version\n");
    return 2;
  }
  guint32 max_rows = 0;
  if (opts.max_rows_arg != NULL && !parse_positive_uint32 (opts.max_rows_arg,
      &max_rows)) {
    g_printerr ("wyctl: invalid --max-rows\n");
    return 2;
  }
  WylClientFactColumn *columns = NULL;
  gsize n_columns = 0;
  if (!parse_columns_arg (opts.columns_arg, &columns, &n_columns)) {
    g_printerr ("wyctl: invalid --columns\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk)) {
    client_fact_columns_clear (columns, n_columns);
    return 2;
  }
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0) {
    client_fact_columns_clear (columns, n_columns);
    return client_rc;
  }
  g_auto (WylClientFactSchemaRegisterResult) result = { 0 };
  wyrelog_error_t rc = wyl_client_fact_schema_register_with_max_rows_result (client,
          tenant,
          graph, opts.namespace_id, opts.relation, schema_version, columns,
          n_columns, max_rows, guard_timestamp, opts.guard_loc_class, guard_risk,
          &result);
  client_fact_columns_clear (columns, n_columns);
  int exit_rc = fact_remote_exit (client, "fact schema register", rc,
          "schema_register_failed");
  /* Any registered schema refuses a repeat, so a refusal cannot confirm
   * the columns by itself (#1332); fact schema status reads them (#1335). */
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the schema register outcome is unknown; repeating "
        "the same command is safe, and schema_already_registered then means "
        "the relation already has a schema, possibly from an earlier "
        "registration; `wyctl fact schema status` shows its columns\n");
  if (exit_rc == 0) {
    if (result.has_outcome)
      g_print ("mutation_class=%s reconcile=%s\n", result.mutation_class,
          result.reconcile ? "true" : "false");
    else
      g_print ("ok\n");
  }
  return exit_rc;
}

/* #1335: prints the registered schema, one line per version and one per
 * column, escaping names as graph list does. */
static int
run_fact_schema_status (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlFactSchemaOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"namespace", 0, 0, G_OPTION_ARG_STRING, &opts.namespace_id, "Namespace",
     "NS"},
    {"relation", 0, 0, G_OPTION_ARG_STRING, &opts.relation, "Relation",
     "REL"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog fact schema status");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact schema status argument: %s\n",
        argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (graph == NULL || graph[0] == '\0' || opts.namespace_id == NULL
      || opts.namespace_id[0] == '\0' || opts.relation == NULL ||
      opts.relation[0] == '\0') {
    g_printerr ("wyctl: missing fact schema target option\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  g_auto (WylClientFactSchemaStatus) schema = { 0 };
  wyrelog_error_t rc = wyl_client_fact_schema_status (client, tenant, graph,
          opts.namespace_id, opts.relation, guard_timestamp,
          opts.guard_loc_class, guard_risk, &schema);
  int exit_rc = fact_remote_exit (client, "fact schema status", rc,
          "schema_status_failed");
  if (exit_rc != 0)
    return exit_rc;
  g_autofree gchar *shown_tenant = g_uri_escape_string (schema.tenant_id,
          NULL, TRUE);
  g_autofree gchar *shown_graph = g_uri_escape_string (schema.graph_id, NULL,
          TRUE);
  g_autofree gchar *shown_namespace = g_uri_escape_string
        (schema.namespace_id, NULL, TRUE);
  g_autofree gchar *shown_relation = g_uri_escape_string
        (schema.relation_name, NULL, TRUE);
  for (gsize i = 0; i < schema.n_versions; i++) {
    const WylClientFactSchemaVersion *version = &schema.versions[i];
    g_autofree gchar *max_rows = version->has_max_rows
        ? g_strdup_printf ("%u", version->max_rows) : g_strdup ("none");
    g_print ("tenant=%s graph=%s namespace=%s relation=%s schema_version=%u "
        "relation_visible=%s max_rows=%s columns=%" G_GSIZE_FORMAT "\n",
        shown_tenant, shown_graph, shown_namespace, shown_relation,
        version->schema_version,
        version->relation_visible ? "true" : "false", max_rows,
        version->n_columns);
    for (gsize j = 0; j < version->n_columns; j++) {
      g_autofree gchar *name = g_uri_escape_string (version->columns[j].name,
              NULL, TRUE);
      g_autofree gchar *type = g_uri_escape_string (version->columns[j].type,
              NULL, TRUE);
      g_print ("column=%s type=%s nullable=%s visible=%s\n", name, type,
          version->columns[j].nullable ? "true" : "false",
          version->columns[j].visible ? "true" : "false");
    }
  }
  return 0;
}

static gchar *
convert_csv_to_tsv (const gchar *input, gsize size)
{
  g_autoptr (GString) out = g_string_sized_new (size);
  for (gsize i = 0; i < size; i++) {
    if (input[i] == '"' || input[i] == '\t')
      return NULL;
    g_string_append_c (out, input[i] == ',' ? '\t' : input[i]);
  }
  return g_string_free (g_steal_pointer (&out), FALSE);
}

typedef enum
{
  WYCTL_FACT_PUT,
  WYCTL_FACT_RETRACT,
  WYCTL_FACT_UPDATE,
} WyctlFactMutation;

/* fact put, retract and update share their options, input handling and
 * receipt; they differ in the route, the failure code and the name they
 * print.  An update's rows carry an op column first (#1344), which the CSV
 * conversion passes through like any other column.  An update without
 * --relation is the graph-wide update (#1393): its rows carry op, relation
 * and schema version before the relation's columns, and it goes to the
 * graph's own :update route. */
static int
run_fact_mutation (const WyctlOptions *global_opts, gint argc, gchar **argv,
    WyctlFactMutation mutation)
{
  g_auto (WyctlFactPutOptions) opts = { 0 };
  const gchar *verb = mutation == WYCTL_FACT_RETRACT ? "retract"
      : mutation == WYCTL_FACT_UPDATE ? "update" : "put";
  const gchar *fail_code = mutation == WYCTL_FACT_RETRACT
      ? "fact_retract_failed" : mutation == WYCTL_FACT_UPDATE
      ? "fact_update_failed" : "fact_append_failed";
  g_autofree gchar *action = g_strdup_printf ("fact %s", verb);
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"namespace", 0, 0, G_OPTION_ARG_STRING, &opts.namespace_id, "Namespace",
     "NS"},
    {"relation", 0, 0, G_OPTION_ARG_STRING, &opts.relation,
     "Relation (fact update: omit for a graph-wide update whose rows name "
     "their relation)", "REL"},
    {"schema-version", 0, 0, G_OPTION_ARG_STRING, &opts.schema_version_arg,
     "Schema version (with --relation)", "N"},
    {"batch-id", 0, 0, G_OPTION_ARG_STRING, &opts.batch_id, "Batch id",
     "ID"},
    {"idempotency-key", 0, 0, G_OPTION_ARG_STRING, &opts.idempotency_key,
     "Idempotency key", "KEY"},
    {"format", 0, 0, G_OPTION_ARG_STRING, &opts.format, "Input format",
     "csv|tsv"},
    {"input", 0, 0, G_OPTION_ARG_STRING, &opts.input, "Input file", "PATH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (action);
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected %s argument: %s\n", action, argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  const gboolean graph_level = mutation == WYCTL_FACT_UPDATE
      && (opts.relation == NULL || opts.relation[0] == '\0');
  if (graph == NULL || graph[0] == '\0' || opts.namespace_id == NULL
      || opts.namespace_id[0] == '\0' || (!graph_level
      && (opts.relation == NULL || opts.relation[0] == '\0'))
      || opts.batch_id == NULL || opts.batch_id[0] == '\0'
      || opts.idempotency_key == NULL || opts.idempotency_key[0] == '\0') {
    g_printerr ("wyctl: missing %s target option\n", action);
    return 2;
  }
  guint32 schema_version = 0;
  if (graph_level) {
    if (opts.schema_version_arg != NULL) {
      g_printerr ("wyctl: a graph-wide fact update takes no "
          "--schema-version; each input row names its relation's\n");
      return 2;
    }
  } else if (!parse_positive_uint32 (opts.schema_version_arg,
      &schema_version)) {
    g_printerr ("wyctl: invalid --schema-version\n");
    return 2;
  }
  if (opts.format == NULL || (g_strcmp0 (opts.format, "csv") != 0 &&
      g_strcmp0 (opts.format, "tsv") != 0)) {
    g_printerr ("wyctl: unsupported --format\n");
    return 2;
  }
  if (opts.input == NULL || opts.input[0] == '\0') {
    g_printerr ("wyctl: missing --input\n");
    return 2;
  }
  g_autofree gchar *input = NULL;
  gsize input_size = 0;
  if (!g_file_get_contents (opts.input, &input, &input_size, &error)) {
    g_printerr ("wyctl: unable to read fact input\n");
    return 2;
  }
  g_autofree gchar *payload = NULL;
  gsize payload_size = input_size;
  if (g_strcmp0 (opts.format, "csv") == 0) {
    payload = convert_csv_to_tsv (input, input_size);
    if (payload == NULL) {
      g_printerr ("wyctl: invalid csv input\n");
      return 2;
    }
    payload_size = strlen (payload);
  } else {
    payload = g_steal_pointer (&input);
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  g_autoptr (WylClientFactAppendResult) result = NULL;
  wyrelog_error_t (*send) (WylClient *, const gchar *, const gchar *,
      const gchar *, const gchar *, guint32, const gchar *, const gchar *,
      const guint8 *, gsize, gint64, const gchar *, gint64,
      WylClientFactAppendResult **) = mutation == WYCTL_FACT_RETRACT
      ? wyl_client_fact_retract_batch : mutation == WYCTL_FACT_UPDATE
      ? wyl_client_fact_update_batch : wyl_client_fact_put_batch;
  wyrelog_error_t rc = graph_level
      ? wyl_client_fact_update_graph (client, tenant, graph, opts.namespace_id,
          opts.batch_id, opts.idempotency_key, (const guint8 *) payload,
          payload_size, guard_timestamp, opts.guard_loc_class, guard_risk,
          &result)
      : send (client, tenant, graph, opts.namespace_id, opts.relation,
          schema_version, opts.batch_id, opts.idempotency_key,
          (const guint8 *) payload, payload_size, guard_timestamp,
          opts.guard_loc_class, guard_risk, &result);
  int exit_rc = fact_remote_exit (client, action, rc, fail_code);
  /* No answer, a success status with an unread body, or a server error:
   * the batch may have been applied (#1324).  The same test as the policy
   * mutation, graph seal and fact forget hints. */
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the %s outcome is unknown; re-running the same "
        "command with the same --batch-id and --idempotency-key is safe, and "
        "replay=true then means it was applied\n", verb);
  if (exit_rc == 0) {
    if (wyl_client_fact_append_result_get_reconcile (result)) {
      g_print ("committed-reconciling operation_id=%s batch_id=%s"
          " payload_digest=%s\n",
          wyl_client_fact_append_result_get_operation_id (result) != NULL
              ? wyl_client_fact_append_result_get_operation_id (result) : "",
          wyl_client_fact_append_result_get_batch_id (result) != NULL
              ? wyl_client_fact_append_result_get_batch_id (result) : "",
          wyl_client_fact_append_result_get_payload_digest (result) != NULL
              ? wyl_client_fact_append_result_get_payload_digest (result)
              : "");
    } else {
      const gchar *result_batch_id =
          wyl_client_fact_append_result_get_batch_id (result);
      const gchar *result_operation_id =
          wyl_client_fact_append_result_get_operation_id (result);
      const gchar *mutation_class =
          wyl_client_fact_append_result_get_mutation_class (result);
      g_autofree gchar *batch_id = g_uri_escape_string (
        result_batch_id != NULL ? result_batch_id : opts.batch_id, NULL,
        TRUE);
      g_autofree gchar *operation_id = g_uri_escape_string (
        result_operation_id != NULL ? result_operation_id :
        opts.idempotency_key, NULL, TRUE);
      g_print ("action=%s batch_id=%s operation_id=%s replay=%s "
          "mutation_class=%s effect=unknown\n", verb,
          batch_id, operation_id,
          wyl_client_fact_append_result_get_inserted (result) ? "false" :
          "true", mutation_class != NULL ? mutation_class : "unknown");
    }
  }
  return exit_rc;
}

static int
run_fact_put (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  return run_fact_mutation (global_opts, argc, argv, WYCTL_FACT_PUT);
}

static void
print_fact_graph_status (const WylClientFactGraphStatus *graph)
{
  g_autofree gchar *graph_id = g_uri_escape_string (graph->graph_id != NULL
      ? graph->graph_id : "", NULL, TRUE);
  g_print ("graph=%s state=%s queryable=%s engine_generation=%"
      G_GUINT64_FORMAT " reason=%s\n", graph_id,
      graph->state_name != NULL ? graph->state_name : "unknown",
      graph->queryable ? "true" : "false", graph->engine_generation,
      graph->last_error_class != NULL ? graph->last_error_class : "none");
}

/* Report the daemon's fact subsystem.  Anonymous callers get the aggregate
 * counts only; typing --tenant or --access-token-file asks for that
 * tenant's per-graph rows, which name tenants and graphs and so need the
 * caller's own credential.  The daemon serves this on its local listener
 * only. */
static int
run_fact_status (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlFactStatusOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Report this tenant's graphs (needs an access token)", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph,
     "Report one graph (needs an access token)", "GRAPH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- report the fact subsystem");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Without --tenant or --access-token-file the request is anonymous and\n"
      "reports aggregate counts only.  With either, the configured default\n"
      "fills the other, and the tenant's graphs are listed.\n"
      "\n"
      "Exit codes:\n"
      "  0: the fact subsystem is ready (with --graph: that graph is\n"
      "     queryable).\n"
      "  1: it is degraded or disabled, or the graph is absent or not\n"
      "     queryable.\n"
      "  2: local arguments, credentials or proxy settings are invalid, or\n"
      "     the daemon transport is refused.\n"
      "  3: the daemon's answer was invalid, or it reported a status newer\n"
      "     than this wyctl knows.\n"
      "  4: the daemon denied the request by policy.\n"
      "  5: transport, busy or internal failure.\n"
      "  6: authentication failed or is required.");
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact status argument: %s\n", argv[1]);
    return 2;
  }
  gboolean authenticated = opts.tenant != NULL
      || opts.access_token_file != NULL;
  if (opts.graph != NULL && !authenticated) {
    g_printerr ("wyctl: fact status --graph needs --tenant or "
        "--access-token-file\n");
    return 2;
  }
  if (opts.graph != NULL && opts.graph[0] == '\0') {
    g_printerr ("wyctl: invalid --graph\n");
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)
      || !wyl_client_human_url_is_allowed (daemon_url, global_opts->allow_remote_http)) {
    g_printerr ("wyctl: invalid daemon transport for fact status\n");
    return 2;
  }
  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *access_token = NULL;
  if (authenticated) {
    tenant = wyctl_resolve_string_option (opts.tenant, global_opts->settings,
            "default-tenant");
    g_autofree gchar *access_token_file =
        wyctl_resolve_string_option (opts.access_token_file,
            global_opts->settings, "access-token-file");
    if (tenant == NULL || tenant[0] == '\0') {
      g_printerr ("wyctl: missing --tenant\n");
      return 2;
    }
    int token_rc = load_access_token_file (access_token_file, &access_token);
    if (token_rc != 0)
      return token_rc;
  }
  /* Exit 1 reports an unhealthy store here, so a proxy setup failure uses
   * the local-argument code instead. */
  if (!wyctl_check_proxy_environment ())
    return 2;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);
  g_auto (WylClientFactStatus) status = { 0 };
  wyrelog_error_t rc = wyl_client_fact_status (client, access_token, tenant,
          &status);
  if (rc == WYRELOG_E_IO && wyl_client_get_last_http_status (client) == 200) {
    g_printerr ("wyctl: fact status failed: invalid daemon response\n");
    return 3;
  }
  int exit_rc = fact_remote_exit (client, "fact status", rc,
          "fact_status_failed");
  if (exit_rc != 0)
    return exit_rc;

  g_autofree gchar *escaped_tenant = tenant != NULL
      ? g_uri_escape_string (tenant, NULL, TRUE) : NULL;
  g_autofree gchar *scope = escaped_tenant != NULL
      ? g_strdup_printf ("scope=tenant tenant=%s", escaped_tenant)
      : g_strdup ("scope=anonymous");
  g_print ("%s status=%s graphs_total=%" G_GUINT64_FORMAT
      " graphs_ready=%" G_GUINT64_FORMAT " graphs_degraded=%" G_GUINT64_FORMAT
      " graphs_provisioned=%" G_GUINT64_FORMAT " graphs_sealed=%"
      G_GUINT64_FORMAT "\n", scope,
      status.status_name != NULL ? status.status_name : "unknown",
      status.graphs_total, status.graphs_ready, status.graphs_degraded,
      status.graphs_provisioned, status.graphs_sealed);
  if (opts.graph != NULL) {
    for (gsize i = 0; i < status.n_graphs; i++) {
      if (g_strcmp0 (status.graphs[i].graph_id, opts.graph) != 0)
        continue;
      print_fact_graph_status (&status.graphs[i]);
      return status.graphs[i].queryable ? 0 : 1;
    }
    g_autofree gchar *graph_id = g_uri_escape_string (opts.graph, NULL, TRUE);
    g_print ("graph=%s state=absent\n", graph_id);
    return 1;
  }
  for (gsize i = 0; i < status.n_graphs; i++)
    print_fact_graph_status (&status.graphs[i]);
  switch (status.status) {
    case WYL_CLIENT_FACT_STATUS_READY:
      return 0;
    case WYL_CLIENT_FACT_STATUS_DEGRADED:
    case WYL_CLIENT_FACT_STATUS_DISABLED:
      return 1;
    case WYL_CLIENT_FACT_STATUS_UNKNOWN:
    default:
      return 3;
  }
}

/* Ask the daemon to check one graph's store path, identity and schema
 * against the policy store without changing anything. */
static int
run_fact_verify (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlFactVerifyOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- verify one graph's fact store");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Exit codes:\n"
      "  0: the graph's store matches its path, identity and schema.\n"
      "  1: the daemon found a mismatch (fact_graph_verification_failed).\n"
      "  2: local arguments, credentials or proxy settings are invalid.\n"
      "  3: the daemon rejected the request as invalid.\n"
      "  4: the daemon denied the request by policy.\n"
      "  5: missing graph; transport, busy or internal failure.\n"
      "  6: authentication failed or is required.");
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact verify argument: %s\n", argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  if (graph == NULL || graph[0] == '\0') {
    g_printerr ("wyctl: missing --graph\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  /* create_fact_client returns 1 only for a proxy setup failure, and exit 1
   * reports a verification mismatch here. */
  if (client_rc != 0)
    return client_rc == 1 ? 2 : client_rc;
  g_auto (WylClientFactGraphVerification) verification = { 0 };
  wyrelog_error_t rc = wyl_client_fact_graph_verify (client, tenant, graph,
          guard_timestamp, opts.guard_loc_class, guard_risk, &verification);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *error_code = wyl_client_dup_last_error_code (client);
  if (rc == WYRELOG_E_POLICY && wyl_client_get_last_http_status (client) == 409
      && g_strcmp0 (error_code, "fact_graph_verification_failed") == 0) {
    g_print ("tenant=%s graph=%s verified=false\n", escaped_tenant,
        escaped_graph);
    g_printerr ("wyctl: fact verify failed: fact_graph_verification_failed\n");
    return 1;
  }
  int exit_rc = fact_remote_exit (client, "fact verify", rc,
          "fact_verify_failed");
  if (exit_rc == 0)
    g_print ("tenant=%s graph=%s verified=true "
        "orphan_repair_candidate_batches=%" G_GUINT64_FORMAT
        " orphan_repair_candidate_rows=%" G_GUINT64_FORMAT "\n",
        escaped_tenant, escaped_graph,
        verification.orphan_repair_candidate_batches,
        verification.orphan_repair_candidate_rows);
  return exit_rc;
}

/* What tells forget and repair apart for the operator: the words, the codes
 * the daemon gives their outcomes, and the client call.  Both erase rows of
 * one batch irreversibly and take the same target. */
typedef struct
{
  const gchar *command;
  const gchar *action;
  const gchar *summary;
  const gchar *description;
  const gchar *batch_id_help;
  const gchar *confirm_refusal;
  const gchar *audit_failed_code;
  const gchar *failed_code;
  const gchar *unknown_hint;
  wyrelog_error_t (*send) (WylClient *client, const gchar *tenant,
      const gchar *graph, const gchar *namespace_id, const gchar *relation,
      guint32 schema_version, const gchar *batch_id, const gchar *operator_id,
      const gchar *reason, gint64 guard_timestamp,
      const gchar *guard_loc_class, gint64 guard_risk,
      WylClientFactForgetResult *out_result);
} WyctlFactEraseCommand;

static const WyctlFactEraseCommand wyctl_fact_forget_command = {
  .command = "fact forget",
  .action = "forget",
  .summary = "- erase every row of one fact batch",
  .description =
      "The erase cannot be undone.  --operator is an annotation; the audited\n"
      "actor is the subject of the access token.\n"
      "\n"
      "Exit codes:\n"
      "  0: the batch was erased and the erase was audited.\n"
      "  2: local arguments or credentials are invalid; nothing was sent.\n"
      "  3: the daemon rejected the request as invalid.\n"
      "  4: the daemon denied the request by policy or the graph is sealed.\n"
      "  5: missing batch, graph or schema; transport, busy, internal or\n"
      "     unreadable-response failure, including rows erased without an\n"
      "     audit record.  Without a readable answer the outcome is unknown;\n"
      "     re-run the same command to learn it.\n"
      "  6: authentication failed or is required.",
  .batch_id_help = "Batch id to erase",
  .confirm_refusal =
      "wyctl: fact forget erases the batch permanently; pass --confirm\n",
  .audit_failed_code = "fact_forget_audit_failed",
  .failed_code = "fact_forget_failed",
  .unknown_hint =
      "wyctl: the forget outcome is unknown; re-run the same command, and a "
      "404 fact_batch_not_found then means the batch is already erased or "
      "never existed\n",
  .send = wyl_client_fact_forget_batch,
};

/* #1280: the rows an old wrong-relation forget left in a batch's actual
 * projection.  fact verify counts the candidates; the target names the
 * rows' actual relation, namespace and schema version. */
static const WyctlFactEraseCommand wyctl_fact_repair_command = {
  .command = "fact repair",
  .action = "repair",
  .summary = "- erase the rows an old wrong-relation forget left behind",
  .description =
      "The erase cannot be undone.  The relation, namespace and schema\n"
      "version name the rows' actual projection; fact verify counts the\n"
      "candidates.  --operator is an annotation; the audited actor is the\n"
      "subject of the access token.\n"
      "\n"
      "Exit codes:\n"
      "  0: the rows were erased and the repair was audited.\n"
      "  2: local arguments or credentials are invalid; nothing was sent.\n"
      "  3: the daemon rejected the request as invalid.\n"
      "  4: the daemon denied the request by policy or the graph is sealed.\n"
      "  5: the batch is not a repair candidate, or is already repaired;\n"
      "     missing graph or schema; transport, busy, internal or\n"
      "     unreadable-response failure, including rows erased without an\n"
      "     audit record.  Without a readable answer the outcome is unknown;\n"
      "     re-run the same command to learn it.\n"
      "  6: authentication failed or is required.",
  .batch_id_help = "Batch id whose orphaned rows to erase",
  .confirm_refusal =
      "wyctl: fact repair erases the orphaned rows permanently; pass --confirm\n",
  .audit_failed_code = "fact_orphan_repair_audit_failed",
  .failed_code = "fact_repair_failed",
  .unknown_hint =
      "wyctl: the repair outcome is unknown; re-run the same command, and a "
      "404 fact_orphan_repair_candidate_not_found then means the rows are "
      "already repaired or were never a candidate\n",
  .send = wyl_client_fact_repair_batch,
};

/* Erase rows of one committed batch.  The erase cannot be undone, so the
 * target must be typed on the command line: --confirm, --tenant and --graph
 * are checked before any file is read or request is sent, and the tenant
 * and graph never fall back to the configured defaults. */
static int
run_fact_erase (const WyctlOptions *global_opts, gint argc, gchar **argv,
    const WyctlFactEraseCommand *cmd)
{
  g_auto (WyctlFactForgetOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Tenant (required; no configured default)", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph,
     "Graph (required; no configured default)", "GRAPH"},
    {"namespace", 0, 0, G_OPTION_ARG_STRING, &opts.namespace_id, "Namespace",
     "NS"},
    {"relation", 0, 0, G_OPTION_ARG_STRING, &opts.relation, "Relation",
     "REL"},
    {"schema-version", 0, 0, G_OPTION_ARG_STRING, &opts.schema_version_arg,
     "Schema version", "N"},
    {"batch-id", 0, 0, G_OPTION_ARG_STRING, &opts.batch_id,
     cmd->batch_id_help, "ID"},
    {"operator", 0, 0, G_OPTION_ARG_STRING, &opts.operator_id,
     "Operator annotation recorded with the erase", "NAME"},
    {"reason", 0, 0, G_OPTION_ARG_STRING, &opts.reason,
     "Reason recorded with the erase", "TEXT"},
    {"confirm", 0, 0, G_OPTION_ARG_NONE, &opts.confirm,
     "Confirm the irreversible erase", NULL},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (cmd->summary);
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context, cmd->description);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected %s argument: %s\n", cmd->command, argv[1]);
    return 2;
  }
  if (!opts.confirm) {
    g_printerr ("%s", cmd->confirm_refusal);
    return 2;
  }
  if (opts.tenant == NULL || opts.tenant[0] == '\0' || opts.graph == NULL
      || opts.graph[0] == '\0') {
    g_printerr ("wyctl: %s needs --tenant and --graph on the command line\n",
        cmd->command);
    return 2;
  }
  if (opts.namespace_id == NULL || opts.namespace_id[0] == '\0'
      || opts.relation == NULL || opts.relation[0] == '\0'
      || opts.batch_id == NULL || opts.batch_id[0] == '\0'
      || opts.operator_id == NULL || opts.operator_id[0] == '\0'
      || opts.reason == NULL || opts.reason[0] == '\0') {
    g_printerr ("wyctl: missing %s target option\n", cmd->command);
    return 2;
  }
  guint32 schema_version = 0;
  if (!parse_positive_uint32 (opts.schema_version_arg, &schema_version)) {
    g_printerr ("wyctl: invalid --schema-version\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, opts.tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  g_auto (WylClientFactForgetResult) result = { 0 };
  wyrelog_error_t rc = cmd->send (client, opts.tenant, opts.graph,
          opts.namespace_id, opts.relation, schema_version, opts.batch_id,
          opts.operator_id, opts.reason, guard_timestamp, opts.guard_loc_class,
          guard_risk, &result);
  g_autofree gchar *batch_id = g_uri_escape_string (opts.batch_id, NULL,
          TRUE);
  if (rc == WYRELOG_E_INVALID
      && wyl_client_get_last_http_status (client) == 0) {
    /* Refused before any request by the client's own checks. */
    g_printerr ("wyctl: %s refused: a value holds a control byte, "
        "--batch-id is \"operator\" or \"reason\", --operator is "
        "\"reason\", or the request exceeds 4096 bytes\n", cmd->command);
    return 2;
  }
  g_autofree gchar *error_code = wyl_client_dup_last_error_code (client);
  if (rc != WYRELOG_E_OK && !result.purged
      && g_strcmp0 (error_code, cmd->audit_failed_code) == 0) {
    /* The daemon names this error only after the rows are gone. */
    (void) fact_remote_exit (client, cmd->command, rc,
        cmd->audit_failed_code);
    g_printerr ("wyctl: rows erased; audit record failed; do not retry\n");
    return 5;
  }
  if (rc != WYRELOG_E_OK && result.purged && !result.audit_recorded) {
    g_print ("action=%s batch_id=%s rows_purged=%" G_GUINT64_FORMAT
        " purged=true audit=failed\n", cmd->action, batch_id,
        result.rows_purged);
    (void) fact_remote_exit (client, cmd->command, rc,
        cmd->audit_failed_code);
    g_printerr ("wyctl: rows erased; audit record failed; do not retry\n");
    return 5;
  }
  int exit_rc = fact_remote_exit (client, cmd->command, rc, cmd->failed_code);
  if (exit_rc == 0) {
    g_print ("action=%s batch_id=%s rows_purged=%" G_GUINT64_FORMAT
        " mutation_class=%s reconcile=%s\n", cmd->action, batch_id,
        result.rows_purged,
        result.mutation_class != NULL ? result.mutation_class : "unknown",
        result.reconcile ? "true" : "false");
  } else {
    /* No response, a success status with an unreadable body, or a server
     * error: the erase may have committed, since the daemon records its
     * intent first and a failed cleanup after the commit answers 500. */
    if (wyctl_remote_outcome_unknown (client, rc))
      g_printerr ("%s", cmd->unknown_hint);
  }
  return exit_rc;
}

static int
run_fact_forget (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  return run_fact_erase (global_opts, argc, argv,
             &wyctl_fact_forget_command);
}

static int
run_fact_repair (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  return run_fact_erase (global_opts, argc, argv,
             &wyctl_fact_repair_command);
}

static int
run_fact_retract (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  return run_fact_mutation (global_opts, argc, argv, WYCTL_FACT_RETRACT);
}

static int
run_fact_update (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  return run_fact_mutation (global_opts, argc, argv, WYCTL_FACT_UPDATE);
}

/* #1213: registers the rule pack in --file as the graph's next pack version
 * and prints the stored identity.  A refused pack names the rule, the atom
 * and, for a cycle, every rule on it. */
static int
run_fact_rule_pack_register (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlFactRulePackOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"file", 0, 0, G_OPTION_ARG_STRING, &opts.file,
     "Rule pack, one rule per line", "PATH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog fact rule-pack register");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact rule-pack register argument: %s\n",
        argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (graph == NULL || graph[0] == '\0' || opts.file == NULL
      || opts.file[0] == '\0') {
    g_printerr ("wyctl: missing fact rule-pack target option\n");
    return 2;
  }
  g_autofree gchar *pack = NULL;
  gsize pack_len = 0;
  g_autoptr (GError) read_error = NULL;
  if (!g_file_get_contents (opts.file, &pack, &pack_len, &read_error)) {
    g_printerr ("wyctl: cannot read --file: %s\n", read_error->message);
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  g_auto (WylClientFactRulePack) stored = { 0 };
  g_auto (WylClientFactRulePackRejection) refusal = { 0 };
  wyrelog_error_t rc = wyl_client_fact_rule_pack_register (client, tenant,
          graph, pack, pack_len, guard_timestamp, opts.guard_loc_class,
          guard_risk, &stored, &refusal);
  int exit_rc = fact_remote_exit (client, "fact rule-pack register", rc,
          "rule_pack_register_failed");
  if (refusal.reason != NULL) {
    g_autoptr (GString) line = g_string_new (NULL);
    g_string_printf (line, "wyctl: rule %u atom %u: %s", refusal.rule_index,
        refusal.atom_index, refusal.reason);
    for (gsize i = 0; i < refusal.n_cycle_rules; i++)
      g_string_append_printf (line, "%s%u", i == 0 ? " (cycle through rules "
          : ",", refusal.cycle_rules[i]);
    if (refusal.n_cycle_rules > 0)
      g_string_append_c (line, ')');
    g_printerr ("%s\n", line->str);
  }
  /* Every registration stores a new version, so a repeat is not a no-op. */
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the rule-pack register outcome is unknown; if it "
        "landed, repeating the command stores the same rules again as the "
        "next version\n");
  if (exit_rc == 0)
    g_print ("tenant=%s graph=%s pack_version=%u rules=%u digest=%s\n",
        stored.tenant_id, stored.graph_id, stored.pack_version,
        stored.rule_count, stored.pack_digest);
  return exit_rc;
}

static int
run_fact_rule_pack (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing fact rule-pack command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "register") == 0)
    return run_fact_rule_pack_register (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown fact rule-pack command: %s\n", argv[1]);
  return 2;
}

static int
run_fact_schema (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing fact schema command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "register") == 0)
    return run_fact_schema_register (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "status") == 0)
    return run_fact_schema_status (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown fact schema command: %s\n", argv[1]);
  return 2;
}

static int
run_fact_quota (const WyctlOptions *global_opts, gboolean configure,
    gint argc, gchar **argv)
{
  g_auto (WyctlFactQuotaOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"dimension", 0, 0, G_OPTION_ARG_STRING, &opts.dimension,
     "Quota dimension (graph_count, write_rate, schema_count, "
     "concurrent_opens, logical_bytes, or physical_bytes)", "DIMENSION"},
    {"limit", 0, 0, G_OPTION_ARG_STRING, &opts.limit_arg,
     "Maximum graph count (0 denies graph creation)", "N"},
    {"row-limit", 0, 0, G_OPTION_ARG_STRING, &opts.row_limit_arg,
     "Maximum logical fact rows (paired with logical_bytes)", "N"},
    {"rate-per-second", 0, 0, G_OPTION_ARG_STRING,
     &opts.rate_per_second_arg, "Fact writes per second", "N"},
    {"burst", 0, 0, G_OPTION_ARG_STRING, &opts.burst_arg,
     "Fact write burst", "N"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING,
     &opts.access_token_file, "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_loc_class, "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (
    configure ? "- wyrelog fact quota configure" :
    "- wyrelog fact quota status");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact quota argument: %s\n", argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url = wyctl_resolve_string_option (
    global_opts->daemon_url, global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg = wyctl_resolve_uint_option_as_string (
    global_opts->timeout_ms_arg, global_opts->settings,
    "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file = wyctl_resolve_string_option (
    opts.access_token_file, global_opts->settings, "access-token-file");
  const gchar *dimension = opts.dimension != NULL ? opts.dimension :
      "graph_count";
  if (g_strcmp0 (dimension, "graph_count") != 0
      && g_strcmp0 (dimension, "write_rate") != 0
      && g_strcmp0 (dimension, "schema_count") != 0
      && g_strcmp0 (dimension, "concurrent_opens") != 0
      && g_strcmp0 (dimension, "logical_bytes") != 0
      && g_strcmp0 (dimension, "physical_bytes") != 0) {
    g_printerr ("wyctl: invalid --dimension\n");
    return 2;
  }
  gint64 parsed_limit = 0;
  gint64 parsed_row_limit = 0;
  gint64 parsed_rate = 0;
  gint64 parsed_burst = 0;
  if (g_strcmp0 (dimension, "logical_bytes") == 0) {
    if (opts.rate_per_second_arg != NULL || opts.burst_arg != NULL
        || (configure && (opts.limit_arg == NULL
        || opts.row_limit_arg == NULL))
        || (!configure && (opts.limit_arg != NULL
        || opts.row_limit_arg != NULL))) {
      g_printerr ("wyctl: logical_bytes requires --limit and --row-limit when configuring\n");
      return 2;
    }
    if (configure && (!parse_nonnegative_int64 (opts.limit_arg, &parsed_limit)
        || !parse_nonnegative_int64 (opts.row_limit_arg, &parsed_row_limit))) {
      g_printerr ("wyctl: invalid logical_bytes quota\n");
      return 2;
    }
  } else if (g_strcmp0 (dimension, "graph_count") == 0) {
    if (opts.rate_per_second_arg != NULL || opts.burst_arg != NULL
        || (configure && opts.limit_arg == NULL)) {
      g_printerr ("wyctl: graph_count requires --limit and rejects rate options\n");
      return 2;
    }
    if (configure && !parse_nonnegative_int64 (opts.limit_arg, &parsed_limit)) {
      g_printerr ("wyctl: invalid --limit\n");
      return 2;
    }
  } else if (g_strcmp0 (dimension, "schema_count") == 0
      || g_strcmp0 (dimension, "concurrent_opens") == 0) {
    if (opts.rate_per_second_arg != NULL || opts.burst_arg != NULL
        || (configure && opts.limit_arg == NULL)) {
      g_printerr ("wyctl: %s requires --limit and rejects rate options\n",
          g_strcmp0 (dimension, "concurrent_opens") == 0
          ? "concurrent_opens" : "schema_count");
      return 2;
    }
    if (configure && !parse_nonnegative_int64 (opts.limit_arg, &parsed_limit)) {
      g_printerr ("wyctl: invalid --limit\n");
      return 2;
    }
  } else if (g_strcmp0 (dimension, "physical_bytes") == 0) {
    if (opts.rate_per_second_arg != NULL || opts.burst_arg != NULL
        || (configure && opts.limit_arg == NULL)) {
      g_printerr ("wyctl: physical_bytes requires --limit and rejects rate options\n");
      return 2;
    }
    if (configure && !parse_nonnegative_int64 (opts.limit_arg, &parsed_limit)) {
      g_printerr ("wyctl: invalid --limit\n");
      return 2;
    }
  } else {
    if (opts.limit_arg != NULL || (!configure
        && (opts.rate_per_second_arg != NULL || opts.burst_arg != NULL))
        || (configure && (opts.rate_per_second_arg == NULL
        || opts.burst_arg == NULL))) {
      g_printerr ("wyctl: write_rate requires --rate-per-second and --burst\n");
      return 2;
    }
    if (configure && (!parse_nonnegative_int64 (opts.rate_per_second_arg,
        &parsed_rate) || !parse_nonnegative_int64 (opts.burst_arg,
        &parsed_burst) || parsed_rate <= 0 || parsed_burst <= 0
        || parsed_rate > G_MAXINT64 || parsed_burst > G_MAXINT64)) {
      g_printerr ("wyctl: invalid write-rate quota\n");
      return 2;
    }
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  WylClientFactQuotaStatus status = { 0 };
  WylClientFactLogicalQuotaStatus logical_status = { 0 };
  WylClientFactWriteRateQuotaStatus write_rate_status = { 0 };
  WylClientFactSchemaQuotaStatus schema_status = { 0 };
  WylClientFactConcurrentOpenQuotaStatus concurrent_status = { 0 };
  WylClientFactPhysicalQuotaStatus physical_status = { 0 };
  wyrelog_error_t rc;
  if (g_strcmp0 (dimension, "logical_bytes") == 0) {
    rc = configure
        ? wyl_client_fact_logical_quota_configure (client, tenant,
            (guint64) parsed_row_limit, (guint64) parsed_limit,
            guard_timestamp, opts.guard_loc_class, guard_risk,
            &logical_status)
        : wyl_client_fact_logical_quota_status (client, tenant,
            guard_timestamp, opts.guard_loc_class, guard_risk,
            &logical_status);
  } else if (g_strcmp0 (dimension, "write_rate") == 0) {
    rc = configure
        ? wyl_client_fact_write_rate_quota_configure (client, tenant,
            (guint64) parsed_rate, (guint64) parsed_burst, guard_timestamp,
            opts.guard_loc_class, guard_risk, &write_rate_status)
        : wyl_client_fact_write_rate_quota_status (client, tenant,
            guard_timestamp, opts.guard_loc_class, guard_risk,
            &write_rate_status);
  } else if (g_strcmp0 (dimension, "schema_count") == 0) {
    rc = configure
        ? wyl_client_fact_schema_quota_configure (client, tenant,
            (guint64) parsed_limit, guard_timestamp, opts.guard_loc_class,
            guard_risk, &schema_status)
        : wyl_client_fact_schema_quota_status (client, tenant,
            guard_timestamp, opts.guard_loc_class, guard_risk, &schema_status);
  } else if (g_strcmp0 (dimension, "concurrent_opens") == 0) {
    rc = configure
        ? wyl_client_fact_concurrent_open_quota_configure (client, tenant,
            (guint64) parsed_limit, guard_timestamp, opts.guard_loc_class,
            guard_risk, &concurrent_status)
        : wyl_client_fact_concurrent_open_quota_status (client, tenant,
            guard_timestamp, opts.guard_loc_class, guard_risk,
            &concurrent_status);
  } else if (g_strcmp0 (dimension, "physical_bytes") == 0) {
    rc = configure
        ? wyl_client_fact_physical_quota_configure (client, tenant,
            (guint64) parsed_limit, guard_timestamp, opts.guard_loc_class,
            guard_risk, &physical_status)
        : wyl_client_fact_physical_quota_status (client, tenant,
            guard_timestamp, opts.guard_loc_class, guard_risk,
            &physical_status);
  } else {
    rc = configure
        ? wyl_client_fact_quota_configure (client, tenant,
            (guint64) parsed_limit, guard_timestamp, opts.guard_loc_class,
            guard_risk, &status)
        : wyl_client_fact_quota_status (client, tenant, guard_timestamp,
            opts.guard_loc_class, guard_risk, &status);
  }
  int exit_rc = fact_remote_exit (client,
          configure ? "fact quota configure" : "fact quota status", rc,
          "fact_quota_failed");
  /* Every dimension's limit is set absolutely, so a repeat is safe (#1332). */
  if (configure && exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the quota configure outcome is unknown; repeating "
        "the same command is safe, and `wyctl fact quota status --tenant %s "
        "--dimension %s` shows the limit in force\n", tenant, dimension);
  if (exit_rc == 0 && g_strcmp0 (dimension, "logical_bytes") == 0) {
    g_print ("tenant=%s dimension=logical_bytes row_limit=", logical_status.tenant_id);
    if (logical_status.has_limit)
      g_print ("%" G_GUINT64_FORMAT, logical_status.logical_row_limit);
    else
      g_print ("unlimited");
    g_print (" byte_limit=");
    if (logical_status.has_limit)
      g_print ("%" G_GUINT64_FORMAT, logical_status.logical_byte_limit);
    else
      g_print ("unlimited");
    g_print (" committed_rows=%" G_GUINT64_FORMAT
        " committed_bytes=%" G_GUINT64_FORMAT
        " pending_rows=%" G_GUINT64_FORMAT
        " pending_bytes=%" G_GUINT64_FORMAT "\n",
        logical_status.committed_rows, logical_status.committed_bytes,
        logical_status.pending_rows, logical_status.pending_bytes);
  } else if (exit_rc == 0 && g_strcmp0 (dimension, "write_rate") == 0) {
    g_print ("tenant=%s dimension=write_rate rate_per_second=",
        write_rate_status.tenant_id);
    if (write_rate_status.has_limit) {
      g_print ("%" G_GUINT64_FORMAT " burst=%" G_GUINT64_FORMAT "\n",
          write_rate_status.rate_per_second, write_rate_status.burst);
    } else {
      g_print ("unlimited burst=unlimited\n");
    }
  } else if (exit_rc == 0 && g_strcmp0 (dimension, "schema_count") == 0) {
    g_print ("tenant=%s dimension=schema_count limit=", schema_status.tenant_id);
    if (schema_status.has_limit)
      g_print ("%" G_GUINT64_FORMAT, schema_status.hard_limit);
    else
      g_print ("unlimited");
    g_print (" registered=%" G_GUINT64_FORMAT "\n", schema_status.registered);
  } else if (exit_rc == 0 && g_strcmp0 (dimension, "concurrent_opens") == 0) {
    g_print ("tenant=%s dimension=concurrent_opens limit=",
        concurrent_status.tenant_id);
    if (concurrent_status.has_limit)
      g_print ("%" G_GUINT64_FORMAT, concurrent_status.hard_limit);
    else
      g_print ("unlimited");
    g_print (" pending=%" G_GUINT64_FORMAT " active=%" G_GUINT64_FORMAT
        " acquiring=%" G_GUINT64_FORMAT " cleanup_pending=%"
        G_GUINT64_FORMAT " charged=%" G_GUINT64_FORMAT "\n",
        concurrent_status.pending, concurrent_status.active,
        concurrent_status.acquiring, concurrent_status.cleanup_pending,
        concurrent_status.charged);
  } else if (exit_rc == 0 && g_strcmp0 (dimension, "physical_bytes") == 0) {
    g_print ("tenant=%s dimension=physical_bytes limit=", physical_status.tenant_id);
    if (physical_status.has_limit)
      g_print ("%" G_GUINT64_FORMAT, physical_status.hard_limit);
    else
      g_print ("unlimited");
    g_print (" committed_bytes=%" G_GUINT64_FORMAT
        " pending_bytes=%" G_GUINT64_FORMAT
        " reconciling_bytes=%" G_GUINT64_FORMAT "\n",
        physical_status.committed_bytes, physical_status.pending_bytes,
        physical_status.reconciling_bytes);
  } else if (exit_rc == 0) {
    g_print ("tenant=%s dimension=graph_count limit=", status.tenant_id);
    if (status.has_limit)
      g_print ("%" G_GUINT64_FORMAT, status.hard_limit);
    else
      g_print ("unlimited");
    g_print (" committed=%" G_GUINT64_FORMAT " pending=%" G_GUINT64_FORMAT
        "\n", status.committed, status.pending);
  }
  wyl_client_fact_quota_status_clear (&status);
  wyl_client_fact_logical_quota_status_clear (&logical_status);
  wyl_client_fact_write_rate_quota_status_clear (&write_rate_status);
  wyl_client_fact_schema_quota_status_clear (&schema_status);
  wyl_client_fact_concurrent_open_quota_status_clear (&concurrent_status);
  wyl_client_fact_physical_quota_status_clear (&physical_status);
  return exit_rc;
}

static const gchar *
fact_logical_operation_state_name (WylClientFactLogicalOperationState state)
{
  switch (state) {
    case WYL_CLIENT_FACT_LOGICAL_OPERATION_SETTLED:
      return "settled";
    case WYL_CLIENT_FACT_LOGICAL_OPERATION_RECONCILING:
      return "reconciling";
    case WYL_CLIENT_FACT_LOGICAL_OPERATION_CANCELLED:
      return "cancelled";
    case WYL_CLIENT_FACT_LOGICAL_OPERATION_PENDING:
    default:
      return "pending";
  }
}

/* The daemon binds a logical quota operation to a 64-hex-character payload
 * digest; anything else is refused here so no request carries an identity
 * the daemon would reject anyway. */
static gboolean
payload_digest_is_valid (const gchar *digest)
{
  if (digest == NULL || strlen (digest) != 64)
    return FALSE;
  for (const gchar *p = digest; *p != '\0'; p++) {
    if (!g_ascii_isxdigit (*p))
      return FALSE;
  }
  return TRUE;
}

static int
run_fact_quota_operation_status (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlFactQuotaOperationOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"batch-id", 0, 0, G_OPTION_ARG_STRING, &opts.batch_id, "Batch id",
     "ID"},
    {"operation-id", 0, 0, G_OPTION_ARG_STRING, &opts.operation_id,
     "Operation id (the mutation's idempotency key)", "KEY"},
    {"payload-digest", 0, 0, G_OPTION_ARG_STRING, &opts.payload_digest,
     "Payload digest from the committed-reconciling response", "HEX"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING,
     &opts.access_token_file, "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_loc_class, "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (
    "- wyrelog fact quota operation-status");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected fact quota operation-status argument: %s\n",
        argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url = wyctl_resolve_string_option (
    global_opts->daemon_url, global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg = wyctl_resolve_uint_option_as_string (
    global_opts->timeout_ms_arg, global_opts->settings,
    "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file = wyctl_resolve_string_option (
    opts.access_token_file, global_opts->settings, "access-token-file");
  if (graph == NULL || graph[0] == '\0' || opts.batch_id == NULL
      || opts.batch_id[0] == '\0' || opts.operation_id == NULL
      || opts.operation_id[0] == '\0') {
    g_printerr ("wyctl: missing fact quota operation-status target option\n");
    return 2;
  }
  if (!payload_digest_is_valid (opts.payload_digest)) {
    g_printerr ("wyctl: invalid --payload-digest\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  WylClientFactLogicalOperationStatus status = { 0 };
  wyrelog_error_t rc = wyl_client_fact_logical_operation_status (client,
          tenant, graph, opts.batch_id, opts.operation_id,
          opts.payload_digest, guard_timestamp, opts.guard_loc_class,
          guard_risk, &status);
  int exit_rc = fact_remote_exit (client, "fact quota operation-status", rc,
          "fact_quota_operation_status_failed");
  if (exit_rc == 0) {
    g_print ("tenant=%s graph=%s batch_id=%s operation_id=%s state=%s"
        " replay=%s requested_rows=%" G_GUINT64_FORMAT
        " requested_bytes=%" G_GUINT64_FORMAT
        " applied_rows=%" G_GUINT64_FORMAT
        " applied_bytes=%" G_GINT64_FORMAT "\n",
        status.tenant_id != NULL ? status.tenant_id : "",
        status.graph_id != NULL ? status.graph_id : "",
        status.batch_id != NULL ? status.batch_id : "",
        status.operation_id != NULL ? status.operation_id : "",
        fact_logical_operation_state_name (status.state),
        status.replay ? "true" : "false", status.requested_rows,
        status.requested_bytes, status.applied_rows, status.applied_bytes);
  }
  wyl_client_fact_logical_operation_status_clear (&status);
  return exit_rc;
}

static int
run_fact_physical_recompute (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlFactPhysicalRecomputeOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file, "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING, &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class, "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg, "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (
    "- wyrelog fact quota physical recompute");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected argument: %s\n", argv[1]); return 2;
  }
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  if (tenant == NULL || *tenant == '\0' || graph == NULL || *graph == '\0') {
    g_printerr ("wyctl: physical recompute requires --tenant and --graph\n"); return 2;
  }
  gint64 timestamp = 0, risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &timestamp, &risk)) return 2;
  g_autofree gchar *url = wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout = wyctl_resolve_uint_option_as_string (
    global_opts->timeout_ms_arg, global_opts->settings, "default-timeout-ms");
  g_autofree gchar *token = wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");
  g_autoptr (WylClient) client = NULL;
  int exit_rc = create_fact_client (global_opts, url, timeout, tenant, token, &client);
  if (exit_rc != 0) return exit_rc;
  WylClientFactPhysicalQuotaRecomputeResult result = { 0 };
  wyrelog_error_t rc = wyl_client_fact_physical_quota_recompute (client, tenant,
          graph, timestamp, opts.guard_loc_class, risk, &result);
  exit_rc = fact_remote_exit (client, "fact quota physical recompute", rc,
          "fact_physical_quota_recompute_failed");
  if (result.committed || result.outcome_unknown)
    g_print ("tenant=%s graph=%s committed=%s outcome_unknown=%s old_charged_bytes=%"
        G_GUINT64_FORMAT " new_charged_bytes=%" G_GUINT64_FORMAT
        " old_committed_bytes=%" G_GUINT64_FORMAT " new_committed_bytes=%" G_GUINT64_FORMAT "\n",
        result.tenant_id, result.graph_id, result.committed ? "true" : "false",
        result.outcome_unknown ? "true" : "false", result.old_charged_bytes,
        result.new_charged_bytes, result.old_committed_bytes, result.new_committed_bytes);
  wyl_client_fact_physical_quota_recompute_result_clear (&result);
  return exit_rc;
}

static int
run_fact_quota_physical_command (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  if (argc >= 2 && g_strcmp0 (argv[1], "recompute") == 0)
    return run_fact_physical_recompute (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: expected fact quota physical recompute\n");
  return 2;
}

static int
run_fact_quota_command (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing fact quota command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "physical") == 0)
    return run_fact_quota_physical_command (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "configure") == 0)
    return run_fact_quota (global_opts, TRUE, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "status") == 0)
    return run_fact_quota (global_opts, FALSE, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "operation-status") == 0)
    return run_fact_quota_operation_status (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown fact quota command: %s\n", argv[1]);
  return 2;
}

static const gchar *
fact_restore_state_name (WylClientFactRestoreState state)
{
  switch (state) {
    case WYL_CLIENT_FACT_RESTORE_STATE_ELIGIBLE: return "ELIGIBLE";
    case WYL_CLIENT_FACT_RESTORE_STATE_PREPARING: return "PREPARING";
    case WYL_CLIENT_FACT_RESTORE_STATE_PREPARED: return "PREPARED";
    case WYL_CLIENT_FACT_RESTORE_STATE_PREPARED_RESERVED: return "PREPARED_RESERVED";
    case WYL_CLIENT_FACT_RESTORE_STATE_COMMITTING: return "COMMITTING";
    case WYL_CLIENT_FACT_RESTORE_STATE_ACTIVE: return "ACTIVE";
    case WYL_CLIENT_FACT_RESTORE_STATE_ABORTING: return "ABORTING";
    case WYL_CLIENT_FACT_RESTORE_STATE_ABORTED: return "ABORTED";
    case WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED: return "COMMITTED";
    case WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED_FORCED:
      return "COMMITTED_FORCED";
    case WYL_CLIENT_FACT_RESTORE_STATE_UNKNOWN:
    default: return "UNKNOWN";
  }
}

static const gchar *
fact_restore_outcome_name (WylClientFactRestoreOutcome outcome)
{
  switch (outcome) {
    case WYL_CLIENT_FACT_RESTORE_OUTCOME_COMPLETE: return "complete";
    case WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED: return "refused";
    case WYL_CLIENT_FACT_RESTORE_OUTCOME_CONFLICT: return "conflict";
    case WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS: return "in_progress";
    case WYL_CLIENT_FACT_RESTORE_OUTCOME_CANCELLED: return "cancelled";
    case WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN: return "unknown";
    default: return "unknown";
  }
}

static void
fact_restore_append_bundle_placeholders (GString *command)
{
  g_autofree gchar *bundle_arg = g_shell_quote ("<BUNDLE_PATH>");
  g_autofree gchar *digest_arg = g_shell_quote ("<TRUSTED_SHA256>");
  g_string_append_printf (command, " --bundle %s --trusted-sha256 %s",
      bundle_arg, digest_arg);
}

static void
fact_restore_append_execution_placeholders (GString *command)
{
  static const gchar *const options[][2] = {
    {"--access-token-file", "<ACCESS_TOKEN_FILE>"},
    {"--guard-timestamp", "<GUARD_TIMESTAMP_US>"},
    {"--guard-loc-class", "<GUARD_LOC_CLASS>"},
    {"--guard-risk", "<GUARD_RISK>"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (options); i++) {
    g_autofree gchar *quoted = g_shell_quote (options[i][1]);
    g_string_append_printf (command, " %s %s", options[i][0], quoted);
  }
}

/* A tenant journal that answers COMMITTED with publication_eligible true is
 * promoted but not finished (#1595): the operator must resume it.  The
 * terminal receipt is not eligible, and a graph's COMMITTED is final even
 * when eligible, so the scope check excludes it. */
static gboolean
fact_restore_is_live_promoted (const WylClientFactRestoreRequest *request,
    const WylClientFactRestoreResult *result)
{
  return request->scope == WYL_CLIENT_FACT_RESTORE_SCOPE_TENANT
         && result->state == WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED
         && result->publication_eligible;
}

static gchar *
fact_restore_next_command (const gchar *operation,
    const WylClientFactRestoreRequest *request,
    const WylClientFactRestoreResult *result, gboolean retry_begin)
{
  /* PREPARED is the durable point at which the operator must choose between
   * commit and abort. A status query cannot make that choice for them. */
  if ((result->state == WYL_CLIENT_FACT_RESTORE_STATE_PREPARED
      || result->state == WYL_CLIENT_FACT_RESTORE_STATE_PREPARED_RESERVED)
      && g_strcmp0 (operation, "status") == 0)
    return g_strdup ("-");
  if (g_strcmp0 (operation, "status") == 0
      && g_strcmp0 (result->failure_code, "restore_not_found") == 0
      && !retry_begin)
    return g_strdup ("-");
  const gchar *verb = "status";
  gboolean bundle = FALSE, confirm = FALSE, revision = FALSE;
  if (g_strcmp0 (operation, "status") == 0 && retry_begin
      && g_strcmp0 (result->failure_code, "restore_not_found") == 0) {
    verb = "begin"; bundle = TRUE; confirm = TRUE;
  } else {
    switch (result->state) {
      case WYL_CLIENT_FACT_RESTORE_STATE_ELIGIBLE:
        if (g_strcmp0 (operation, "dry-run") == 0 && request->operation_uuid == NULL) {
          verb = "begin"; bundle = TRUE; confirm = TRUE;
        }
        break;
      case WYL_CLIENT_FACT_RESTORE_STATE_PREPARING:
        verb = "prepare"; bundle = TRUE; revision = TRUE; break;
      case WYL_CLIENT_FACT_RESTORE_STATE_PREPARED:
      case WYL_CLIENT_FACT_RESTORE_STATE_PREPARED_RESERVED:
        if (g_strcmp0 (operation, "abort") == 0) {
          verb = "status";
        } else {
          verb = "commit"; bundle = TRUE; revision = TRUE; confirm = TRUE;
        }
        break;
      case WYL_CLIENT_FACT_RESTORE_STATE_COMMITTING:
        verb = "resume"; revision = TRUE; break;
      case WYL_CLIENT_FACT_RESTORE_STATE_ABORTING:
        verb = "abort"; revision = TRUE; confirm = TRUE; break;
      case WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED:
        if (!fact_restore_is_live_promoted (request, result))
          return g_strdup ("-");
        verb = "resume"; revision = TRUE; break;
      /* A forced receipt is final.  No answer ever suggests force-clear:
       * the runbook decides when to use it (#1594). */
      case WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED_FORCED:
      case WYL_CLIENT_FACT_RESTORE_STATE_ACTIVE:
      case WYL_CLIENT_FACT_RESTORE_STATE_ABORTED:
        return g_strdup ("-");
      case WYL_CLIENT_FACT_RESTORE_STATE_UNKNOWN:
        if (g_strcmp0 (operation, "dry-run") == 0
            && request->operation_uuid == NULL
            && request->bundle_path != NULL
            && request->trusted_manifest_sha256 != NULL) {
          verb = "dry-run"; bundle = TRUE;
        }
        break;
      default:
        break;
    }
  }
  g_autofree gchar *daemon_url_arg = g_shell_quote ("<DAEMON_URL>");
  g_autoptr (GString) cmd = g_string_new ("wyctl --daemon-url ");
  g_string_append_printf (cmd, "%s fact restore ", daemon_url_arg);
  g_autofree gchar *tenant_arg = g_shell_quote (request->tenant_id);
  g_string_append_printf (cmd, "%s --scope %s --tenant %s",
      verb, request->scope == WYL_CLIENT_FACT_RESTORE_SCOPE_GRAPH ? "graph" : "tenant",
      tenant_arg);
  if (request->graph_id != NULL) {
    g_autofree gchar *graph_arg = g_shell_quote (request->graph_id);
    g_string_append_printf (cmd, " --graph %s", graph_arg);
  }
  if (request->operation_uuid != NULL) {
    g_autofree gchar *uuid_arg = g_shell_quote (request->operation_uuid);
    g_string_append_printf (cmd, " --uuid %s", uuid_arg);
  } else if (g_strcmp0 (verb, "begin") == 0) {
    g_string_append (cmd, " --uuid NEW_OPERATION_UUID");
  }
  if (revision)
    g_string_append_printf (cmd, " --revision %" G_GUINT64_FORMAT,
        result->revision);
  if (bundle)
    fact_restore_append_bundle_placeholders (cmd);
  gboolean carry_retry_begin = retry_begin ||
      (g_strcmp0 (operation, "begin") == 0
      && result->state == WYL_CLIENT_FACT_RESTORE_STATE_UNKNOWN);
  if (g_strcmp0 (verb, "status") == 0 && carry_retry_begin
      && request->bundle_path != NULL
      && request->trusted_manifest_sha256 != NULL){
    g_string_append (cmd, " --retry-begin");
    fact_restore_append_bundle_placeholders (cmd);
  }
  if (confirm)
    g_string_append (cmd, " --confirm");
  fact_restore_append_execution_placeholders (cmd);
  return g_string_free (g_steal_pointer (&cmd), FALSE);
}

static void
fact_restore_append_optional_json (GString *json, const gchar *name,
    const gchar *value)
{
  g_string_append_c (json, ',');
  append_json_string (json, name);
  g_string_append_c (json, ':');
  if (value == NULL)
    g_string_append (json, "null");
  else
    append_json_string (json, value);
}

static void
fact_restore_print_result (const gchar *operation,
    const WylClientFactRestoreRequest *request,
    const WylClientFactRestoreResult *result, const gchar *format,
    gboolean result_available, gboolean retry_begin)
{
  g_autofree gchar *revision = result->outcome != WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN
      && (result->revision > 0 || result->outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_COMPLETE) ?
      g_strdup_printf ("%" G_GUINT64_FORMAT, result->revision) : NULL;
  g_autofree gchar *expected = request->expected_revision > 0 ?
      g_strdup_printf ("%" G_GUINT64_FORMAT, request->expected_revision) : NULL;
  g_autofree gchar *graph_count = g_strdup_printf ("%" G_GUINT64_FORMAT,
          result->graph_count);
  g_autofree gchar *next = fact_restore_next_command (operation, request,
          result, retry_begin);
  const gchar *operation_uuid = result->operation_uuid != NULL ?
      result->operation_uuid : request->operation_uuid;
  const gchar *outcome = fact_restore_outcome_name (result->outcome);
  const gchar *state = fact_restore_state_name (result->state);
  const gchar *scope = request->scope == WYL_CLIENT_FACT_RESTORE_SCOPE_GRAPH ?
      "graph" : "tenant";
  gboolean eligible = result->publication_eligible;
  if (g_strcmp0 (format, "json") == 0) {
    GString *json = g_string_new ("{");
    append_json_string (json, "operation"); g_string_append_c (json, ':'); append_json_string (json, operation);
    g_string_append (json, ",\"outcome\":"); append_json_string (json, outcome);
    g_string_append (json, ",\"scope\":"); append_json_string (json, scope);
    g_string_append (json, ",\"tenant_id\":"); append_json_string (json, request->tenant_id);
    fact_restore_append_optional_json (json, "graph_id", request->graph_id);
    fact_restore_append_optional_json (json, "operation_uuid", operation_uuid);
    g_string_append (json, ",\"revision\":"); g_string_append (json, revision != NULL ? revision : "null");
    g_string_append (json, ",\"expected_revision\":"); g_string_append (json, expected != NULL ? expected : "null");
    g_string_append (json, ",\"graph_count\":");
    g_string_append (json, result_available ? graph_count : "null");
    g_string_append (json, ",\"publication_eligible\":");
    g_string_append (json, result_available ? (eligible ? "true" : "false") : "null");
    g_string_append (json, ",\"state\":"); append_json_string (json, state);
    fact_restore_append_optional_json (json, "failure_code", result->failure_code);
    fact_restore_append_optional_json (json, "next_command", next);
    g_string_append_c (json, '}');
    g_print ("%s\n", json->str);
    g_string_free (json, TRUE);
    return;
  }
  const gchar *values[] = { operation, outcome, scope, request->tenant_id,
                            request->graph_id, operation_uuid, revision, expected,
                            result_available ? graph_count : NULL,
                            result_available ? (eligible ? "true" : "false") : NULL, state,
                            result->failure_code, next };
  const gchar *keys[] = { "operation", "outcome", "scope", "tenant_id",
                          "graph_id", "operation_uuid", "revision", "expected_revision",
                          "graph_count", "publication_eligible", "state", "failure_code",
                          "next_command" };
  GString *line = g_string_new (NULL);
  for (guint i = 0; i < G_N_ELEMENTS (keys); i++) {
    if (i > 0) g_string_append_c (line, ' ');
    g_string_append_printf (line, "%s=", keys[i]);
    if (values[i] == NULL) {
      g_string_append_c (line, '-');
    } else if (i == 9 || i == 7 || i == 8) {
      g_string_append (line, values[i]);
    } else {
      g_autofree gchar *escaped = g_uri_escape_string (values[i],
              "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-", TRUE);
      g_string_append (line, escaped != NULL ? escaped : "-");
    }
  }
  g_print ("%s\n", line->str);
  g_string_free (line, TRUE);
}

static int
fact_restore_exit (WylClient *client, wyrelog_error_t rc,
    WylClientFactRestoreOutcome outcome, gboolean mutation)
{
  if (outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN)
    return mutation ? 9 : 5;
  if (outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_CONFLICT)
    return 7;
  if (outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS || rc == WYRELOG_E_BUSY)
    return 8;
  if (outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED ||
      outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_CANCELLED || rc == WYRELOG_E_POLICY)
    return 4;
  if (rc == WYRELOG_E_OK)
    return 0;
  if (rc == WYRELOG_E_AUTH)
    return 6;
  if (rc == WYRELOG_E_INVALID)
    return 2;
  if (rc == WYRELOG_E_NOT_FOUND)
    return 4;
  if (mutation && client != NULL && rc == WYRELOG_E_IO
      && !wyl_client_last_response_is_complete (client))
    return 9;
  return 5;
}

static int
run_fact_restore (const WyctlOptions *global_opts, const gchar *operation,
    gint argc, gchar **argv)
{
  g_auto (WyctlFactRestoreOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"scope", 0, 0, G_OPTION_ARG_STRING, &opts.scope, "Restore scope", "tenant|graph"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Destination tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Destination graph", "GRAPH"},
    {"bundle", 0, 0, G_OPTION_ARG_STRING, &opts.bundle, "Restore bundle path", "PATH"},
    {"trusted-sha256", 0, 0, G_OPTION_ARG_STRING, &opts.digest, "Trusted bundle manifest digest", "SHA256"},
    {"uuid", 0, 0, G_OPTION_ARG_STRING, &opts.uuid, "Restore operation UUID", "UUID"},
    {"revision", 0, 0, G_OPTION_ARG_STRING, &opts.revision_arg, "Expected revision", "N"},
    {"format", 0, 0, G_OPTION_ARG_STRING, &opts.format, "Output format", "text|json"},
    {"confirm", 0, 0, G_OPTION_ARG_NONE, &opts.confirm, "Confirm the requested step", NULL},
    {"retry-begin", 0, 0, G_OPTION_ARG_NONE, &opts.retry_begin,
     "Keep the original bundle tuple available for not-found BEGIN recovery", NULL},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file, "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING, &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class, "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg, "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new ("- operate a durable offline restore");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error) || argc != 1) {
    g_printerr ("wyctl: invalid fact restore arguments\n");
    return 2;
  }
  if (opts.tenant == NULL || opts.tenant[0] == '\0' || opts.scope == NULL ||
      (g_strcmp0 (opts.scope, "tenant") != 0 && g_strcmp0 (opts.scope, "graph") != 0) ||
      (g_strcmp0 (opts.scope, "graph") == 0 ? opts.graph == NULL || opts.graph[0] == '\0' : opts.graph != NULL)) {
    g_printerr ("wyctl: restore requires --scope and explicit --tenant; --graph is required only for graph scope\n");
    return 2;
  }
  if (opts.format == NULL) opts.format = g_strdup ("text");
  if (g_strcmp0 (opts.format, "text") != 0 && g_strcmp0 (opts.format, "json") != 0) {
    g_printerr ("wyctl: --format must be text or json\n"); return 2;
  }
  gboolean bundle_op = g_strcmp0 (operation, "dry-run") == 0 || g_strcmp0 (operation, "begin") == 0 ||
      g_strcmp0 (operation, "prepare") == 0 || g_strcmp0 (operation, "commit") == 0;
  gboolean needs_uuid = g_strcmp0 (operation, "dry-run") != 0;
  gboolean force_clear = g_strcmp0 (operation, "force-clear") == 0;
  gboolean needs_revision = g_strcmp0 (operation, "prepare") == 0 || g_strcmp0 (operation, "commit") == 0 ||
      g_strcmp0 (operation, "resume") == 0
      || g_strcmp0 (operation, "abort") == 0 || force_clear;
  gboolean needs_confirm = g_strcmp0 (operation, "begin") == 0
      || g_strcmp0 (operation, "commit") == 0
      || g_strcmp0 (operation, "abort") == 0 || force_clear;
  gboolean is_status = g_strcmp0 (operation, "status") == 0;
  gboolean has_bundle = opts.bundle != NULL || opts.digest != NULL;
  gboolean bundle_pair = opts.bundle != NULL && opts.bundle[0] != '\0' &&
      opts.digest != NULL && opts.digest[0] != '\0';
  gboolean retry_begin = is_status && opts.retry_begin;
  guint64 revision = 0;
  if ((bundle_op && !bundle_pair) ||
      (!bundle_op && has_bundle && !retry_begin) ||
      (retry_begin && !bundle_pair) ||
      (opts.retry_begin && !is_status) ||
      (needs_uuid && (opts.uuid == NULL || opts.uuid[0] == '\0')) ||
      (!needs_uuid && opts.uuid != NULL) ||
      (needs_revision && !parse_positive_uint64 (opts.revision_arg, &revision)) ||
      (!needs_revision && opts.revision_arg != NULL) ||
      (needs_confirm && !opts.confirm) ||
      (!needs_confirm && opts.confirm) ||
      (force_clear && g_strcmp0 (opts.scope, "tenant") != 0)) {
    g_printerr ("wyctl: missing or invalid options for fact restore %s\n", operation);
    return 2;
  }
  if (bundle_pair) {
    if (strlen (opts.digest) != 64) {
      g_printerr ("wyctl: invalid --trusted-sha256\n"); return 2;
    }
    for (const gchar *p = opts.digest; *p != '\0'; p++) {
      if (!g_ascii_isxdigit (*p)) {
        g_printerr ("wyctl: invalid --trusted-sha256\n"); return 2;
      }
    }
  }
  gint64 guard_timestamp = 0, guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk)) return 2;
  g_autoptr (WylClient) client = NULL;
  g_autofree gchar *daemon_url = wyctl_resolve_string_option (
    global_opts->daemon_url, global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg = wyctl_resolve_uint_option_as_string (
    global_opts->timeout_ms_arg, global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file = wyctl_resolve_string_option (
    opts.access_token_file, global_opts->settings, "access-token-file");
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg,
          opts.tenant, access_token_file, &client);
  if (client_rc != 0) return client_rc;
  WylClientFactRestoreRequest request = {
    .scope = g_strcmp0 (opts.scope, "graph") == 0 ? WYL_CLIENT_FACT_RESTORE_SCOPE_GRAPH : WYL_CLIENT_FACT_RESTORE_SCOPE_TENANT,
    .tenant_id = opts.tenant, .graph_id = opts.graph, .bundle_path = opts.bundle,
    .trusted_manifest_sha256 = opts.digest, .operation_uuid = opts.uuid,
    .expected_revision = revision,
    .confirmed = (g_strcmp0 (operation, "begin") == 0
        || g_strcmp0 (operation, "commit") == 0 || force_clear),
    .guard_timestamp = guard_timestamp, .guard_loc_class = opts.guard_loc_class, .guard_risk = guard_risk
  };
  WylClientFactRestoreResult result = { 0 };
  wyrelog_error_t rc;
  if (g_strcmp0 (operation, "dry-run") == 0) rc = wyl_client_fact_restore_dry_run (client, &request, &result);
  else if (g_strcmp0 (operation, "begin") == 0) rc = wyl_client_fact_restore_begin (client, &request, &result);
  else if (g_strcmp0 (operation, "prepare") == 0) rc = wyl_client_fact_restore_prepare (client, &request, &result);
  else if (g_strcmp0 (operation, "commit") == 0) rc = wyl_client_fact_restore_commit (client, &request, &result);
  else if (g_strcmp0 (operation, "resume") == 0) rc = wyl_client_fact_restore_resume (client, &request, &result);
  else if (g_strcmp0 (operation, "abort") == 0) rc = wyl_client_fact_restore_abort (client, &request, &result);
  else if (force_clear)
    rc = wyl_client_fact_restore_force_clear (client, &request, &result);
  else rc = wyl_client_fact_restore_status (client, &request, &result);
  gboolean mutation = needs_uuid && !is_status;
  if (rc == WYRELOG_E_IO && mutation
      && result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_COMPLETE)
    result.outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN;
  if (rc == WYRELOG_E_NOT_FOUND &&
      result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_COMPLETE)
    result.outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED;
  if (rc == WYRELOG_E_IO && !mutation
      && result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_COMPLETE) {
    result.outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN;
    if (g_strcmp0 (operation, "status") == 0)
      result.failure_code = g_strdup ("restore_status_unavailable");
  }
  if (result.failure_code == NULL && rc != WYRELOG_E_OK) {
    const gchar *failure = rc == WYRELOG_E_NOT_FOUND ? "restore_not_found" :
        result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN ?
        "restore_outcome_unknown" :
        result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_CONFLICT ?
        "restore_conflict" :
        result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS ?
        "restore_in_progress" :
        result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED ?
        "restore_refused" : "restore_failed";
    result.failure_code = g_strdup (failure);
  }
  if (rc == WYRELOG_E_OK || result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN ||
      result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_CONFLICT ||
      result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS ||
      result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED ||
      result.outcome == WYL_CLIENT_FACT_RESTORE_OUTCOME_CANCELLED)
    fact_restore_print_result (operation, &request, &result, opts.format,
        rc == WYRELOG_E_OK, retry_begin);
  int exit_rc = fact_restore_exit (client, rc, result.outcome, mutation);
  if (exit_rc == 0 && fact_restore_is_live_promoted (&request, &result))
    exit_rc = 8;
  wyl_client_fact_restore_result_clear (&result);
  return exit_rc;
}

static int
run_fact_restore_command (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing fact restore operation\n"); return 2;
  }
  if (g_strcmp0 (argv[1], "dry-run") == 0)
    return run_fact_restore (global_opts, "dry-run", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "begin") == 0)
    return run_fact_restore (global_opts, "begin", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "prepare") == 0)
    return run_fact_restore (global_opts, "prepare", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "commit") == 0)
    return run_fact_restore (global_opts, "commit", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "resume") == 0)
    return run_fact_restore (global_opts, "resume", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "abort") == 0)
    return run_fact_restore (global_opts, "abort", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "force-clear") == 0)
    return run_fact_restore (global_opts, "force-clear", argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "status") == 0)
    return run_fact_restore (global_opts, "status", argc - 1, argv + 1);
  g_printerr ("wyctl: unknown fact restore operation\n");
  return 2;
}

static int
run_fact (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing fact command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "schema") == 0)
    return run_fact_schema (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "rule-pack") == 0)
    return run_fact_rule_pack (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "quota") == 0)
    return run_fact_quota_command (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "restore") == 0)
    return run_fact_restore_command (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "put") == 0)
    return run_fact_put (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "retract") == 0)
    return run_fact_retract (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "update") == 0)
    return run_fact_update (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "forget") == 0)
    return run_fact_forget (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "repair") == 0)
    return run_fact_repair (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "status") == 0)
    return run_fact_status (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "verify") == 0)
    return run_fact_verify (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown fact command: %s\n", argv[1]);
  return 2;
}

static gboolean
parse_query_limit (const gchar *raw, guint *out_limit)
{
  if (out_limit == NULL)
    return FALSE;
  if (raw == NULL) {
    *out_limit = 0;
    return TRUE;
  }
  if (raw[0] == '\0')
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  guint64 parsed = g_ascii_strtoull (raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0' || parsed == 0 ||
      parsed > G_MAXUINT)
    return FALSE;
  *out_limit = (guint) parsed;
  return TRUE;
}

static int
run_datalog_query (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlDatalogQueryOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"graph", 0, 0, G_OPTION_ARG_STRING, &opts.graph, "Graph", "GRAPH"},
    {"query", 0, 0, G_OPTION_ARG_STRING, &opts.query, "Relation query",
     "ATOM"},
    {"output", 0, 0, G_OPTION_ARG_STRING, &opts.output, "Output format",
     "json"},
    {"limit", 0, 0, G_OPTION_ARG_STRING, &opts.limit_arg, "Row limit", "N"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog datalog query");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected datalog query argument: %s\n", argv[1]);
    return 2;
  }
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *graph = wyctl_resolve_string_option (opts.graph,
          global_opts->settings, "default-graph");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (graph == NULL || graph[0] == '\0' || opts.query == NULL ||
      opts.query[0] == '\0') {
    g_printerr ("wyctl: missing datalog query target option\n");
    return 2;
  }
  if (opts.output != NULL && g_strcmp0 (opts.output, "json") != 0) {
    g_printerr ("wyctl: unsupported --output\n");
    return 2;
  }
  guint limit = 0;
  if (!parse_query_limit (opts.limit_arg, &limit)) {
    g_printerr ("wyctl: invalid --limit\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;
  g_autofree gchar *json = NULL;
  wyrelog_error_t rc = wyl_client_datalog_query_json (client, tenant,
          graph, opts.query, limit, guard_timestamp, opts.guard_loc_class,
          guard_risk, &json);
  int exit_rc = fact_remote_exit (client, "datalog query", rc,
          "datalog_query_failed");
  if (exit_rc == 0)
    g_print ("%s\n", json);
  return exit_rc;
}

static int
run_datalog (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing datalog command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "query") == 0)
    return run_datalog_query (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown datalog command: %s\n", argv[1]);
  return 2;
}

static int
run_audit_query (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlAuditOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"filter", 0, 0, G_OPTION_ARG_STRING, &opts.filter,
     "Audit event filter", "FILTER"},
    {"limit", 0, 0, G_OPTION_ARG_STRING, &opts.limit_arg,
     "Maximum events to print", "N"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog audit query");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Exit codes:\n"
      "  0: audit query succeeded.\n"
      "  1: proxy setup failed.\n"
      "  2: local arguments or credentials are invalid.\n"
      "  3: the daemon returned an invalid request or response.\n"
      "  4: the daemon denied the request by policy.\n"
      "  5: transport or internal failure.\n"
      "  6: authentication failed or is required.");

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected audit query argument: %s\n", argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings,
          "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }

  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }

  gint64 guard_timestamp = 0;
  if (!parse_nonnegative_int64 (opts.guard_timestamp_arg, &guard_timestamp)) {
    g_printerr ("wyctl: invalid --guard-timestamp\n");
    return 2;
  }
  if (opts.guard_loc_class == NULL ||
      !wyl_guard_loc_class_is_valid (opts.guard_loc_class)) {
    g_printerr ("wyctl: invalid --guard-loc-class\n");
    return 2;
  }
  gint64 guard_risk = 0;
  if (!parse_nonnegative_int64 (opts.guard_risk_arg, &guard_risk) ||
      guard_risk > 100) {
    g_printerr ("wyctl: invalid --guard-risk\n");
    return 2;
  }
  guint limit = 0;
  if (!parse_audit_limit (opts.limit_arg, &limit)) {
    g_printerr ("wyctl: invalid --limit\n");
    return 2;
  }

  g_autofree gchar *access_token = NULL;
  int token_rc = load_access_token_file (access_token_file, &access_token);
  if (token_rc != 0)
    return token_rc;

  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK ||
      wyl_client_set_bearer_credentials (client, access_token,
      WYL_TENANT_DEFAULT) != WYRELOG_E_OK) {
    g_printerr ("wyctl: invalid audit credentials\n");
    return 2;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);

  g_autoptr (WylAuditIter) iter = NULL;
  wyrelog_error_t query_rc = wyl_client_audit_query_with_guard_context (client,
          opts.filter, guard_timestamp, opts.guard_loc_class, guard_risk, &iter);
  if (query_rc != WYRELOG_E_OK)
    return fact_remote_exit (client, "audit query", query_rc,
               "audit_query_failed");

  g_autoptr (GString) json = g_string_new ("[");
  guint emitted = 0;
  gboolean has_next = FALSE;
  while (emitted < limit) {
    wyrelog_error_t next_rc = wyl_audit_iter_next (iter, &has_next);
    if (next_rc != WYRELOG_E_OK)
      return fact_remote_exit (client, "audit query", next_rc,
                 "audit_query_failed");
    if (!has_next)
      break;

    g_autoptr (WylAuditEvent) event = wyl_audit_iter_ref_event (iter);
    if (event == NULL) {
      g_printerr ("wyctl: audit query failed\n");
      return 3;
    }
    if (emitted > 0)
      g_string_append_c (json, ',');
    append_audit_event_json (json, event);
    emitted++;
  }
  g_string_append (json, "]\n");
  g_print ("%s", json->str);
  return 0;
}

static int
run_audit (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing audit command\n");
    return 2;
  }

  if (g_strcmp0 (argv[1], "query") == 0)
    return run_audit_query (global_opts, argc - 1, argv + 1);

  g_printerr ("wyctl: unknown audit command: %s\n", argv[1]);
  return 2;
}

/* ----------------------------------------------------------------------
 * wyctl mfa enroll / mfa reset (issue #331 commit 6).
 *
 * These two subcommands are offline operator commands: they open the
 * policy authority store directly (mirroring `wyctl key rotate'), mint
 * a fresh TOTP seed, print the otpauth URI and base32 secret to stdout,
 * prompt the operator on stdin for the current 6-digit code, and only
 * persist the enrollment row after the code verifies.  Aborts before
 * verification (EOF / wrong code) leave the store untouched.
 *
 * The bootstrap auto-revoke: when the bootstrap admin enrolls for the
 * first time, the one-shot `wr.login.skip_mfa' direct permission that
 * the daemon armed at bootstrap is retracted in the same invocation —
 * the admin has now demonstrated possession of the TOTP factor, so the
 * "skip MFA" escape hatch must close.  This is the only host that
 * retracts that permission; the daemon's verify path never does.
 *
 * Audit-event vocabulary (action column in audit_events):
 *   mfa_enrolled            - successful enrollment.  resource_id carries
 *                             the enrollment row's uuidv7 id (not the
 *                             subject), so an auditor can correlate the
 *                             audit row 1:1 with the totp_enrollments row.
 *   mfa_reset               - successful reset (delete + re-enroll).
 *                             Same resource_id convention as mfa_enrolled.
 *   mfa_skip_mfa_revoked    - one-shot bootstrap auto-revoke side-effect.
 *                             resource_id carries the SUBJECT (not the
 *                             enrollment id) to match the rest of the
 *                             direct-permission mutation audit convention:
 *                             revokes name the principal whose grant was
 *                             pulled, not the enrollment that triggered
 *                             the side-effect.
 *
 * Footgun coverage (see #331 architect / critic brief):
 *   F2: the audit row carries only subject_id and the enrollment record
 *       UUIDv7 (as resource_id) — never the seed or the otpauth URI.
 *   F4: every error path that touched the in-memory secret runs
 *       wyl_totp_enrollment_clear before bailing, which calls
 *       sodium_memzero on the 20-byte seed buffer.
 */

#define WYCTL_MFA_OTPAUTH_ISSUER "wyrelog"

/* Per RFC 3986, percent-encode anything outside the unreserved set so
 * the label and query-parameter segments parse cleanly under the
 * Google Authenticator Key URI Format.  GLib's g_uri_escape_string
 * applies RFC 3986 percent-encoding for everything outside [A-Za-z0-9]
 * + the explicit unreserved set; we pass `reserved_chars_allowed = NULL'
 * so ':' and '/' are encoded even though the URI grammar permits them
 * in some contexts. */
static gchar *
wyctl_mfa_encode_uri_segment (const gchar *raw)
{
  return g_uri_escape_string (raw, NULL, FALSE);
}

/* Build the otpauth:// URI for `subject' with the given base32 secret.
 * The issuer is "wyrelog" (hardcoded to match the brand the daemon
 * stamps elsewhere).  Returns a freshly allocated string owned by the
 * caller. */
static gchar *
wyctl_mfa_build_otpauth_uri (const gchar *subject, const gchar *base32_secret)
{
  g_autofree gchar *issuer_enc =
      wyctl_mfa_encode_uri_segment (WYCTL_MFA_OTPAUTH_ISSUER);
  g_autofree gchar *subject_enc = wyctl_mfa_encode_uri_segment (subject);
  /* The base32 alphabet is already URL-safe; emit it verbatim so the
   * operator can paste it into authenticator apps that expect the
   * canonical base32 form. */
  return g_strdup_printf
           ("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
             issuer_enc, subject_enc, base32_secret, issuer_enc);
}

/* Read a single line from stdin and parse it as a 6-digit decimal code.
 * Returns FALSE on EOF, malformed input, or a value outside [0,999999].
 * The buffer is zeroed before return to keep the typed code out of
 * heap residue. */
static gboolean
wyctl_mfa_read_six_digit_code (guint *out_code)
{
  gchar buf[64];
  if (fgets (buf, (int) sizeof buf, stdin) == NULL)
    return FALSE;
  gsize len = strlen (buf);
  while (len > 0
      && (buf[len - 1] == '\n' || buf[len - 1] == '\r'
      || buf[len - 1] == ' ' || buf[len - 1] == '\t'))
    buf[--len] = '\0';
  if (len != WYL_TOTP_DIGITS) {
    sodium_memzero (buf, sizeof buf);
    return FALSE;
  }
  for (gsize i = 0; i < len; i++) {
    if (!g_ascii_isdigit (buf[i])) {
      sodium_memzero (buf, sizeof buf);
      return FALSE;
    }
  }
  errno = 0;
  gchar *end = NULL;
  gint64 parsed = g_ascii_strtoll (buf, &end, 10);
  sodium_memzero (buf, sizeof buf);
  if (errno != 0 || end == NULL || *end != '\0' || parsed < 0
      || parsed > 999999)
    return FALSE;
  *out_code = (guint) parsed;
  return TRUE;
}

/* Open the policy store named by --store and --keyprovider.  When
 * --keyprovider is absent the store is opened unencrypted; this is the
 * code path test harnesses exercise.  Production operators must
 * provide --keyprovider; the daemon refuses to load a store written
 * unencrypted on a host that expects encryption, so this command does
 * not enforce a policy of its own. */
static wyrelog_error_t
wyctl_mfa_open_store (const WyctlMfaOptions *opts, wyl_policy_store_t **out)
{
  if (opts->keyprovider_path != NULL && opts->keyprovider_path[0] != '\0') {
    wyl_keyprovider_file_t *kp =
        wyl_keyprovider_file_new_from_spec (opts->keyprovider_path);
    if (kp == NULL)
      return WYRELOG_E_IO;
    wyl_policy_store_open_options_t open_opts = {
      .path = opts->store_path,
      .keyprovider_vtable = wyl_keyprovider_file_get_vtable (),
      .keyprovider_state = kp,
      .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
      .require_encrypted = TRUE,
    };
    return wyl_policy_store_open_with_options (&open_opts, out);
  }
  return wyl_policy_store_open (opts->store_path, out);
}

/* Common enroll flow shared by `wyctl mfa enroll' and the post-delete
 * second half of `wyctl mfa reset'.  Owns the seed buffer for the
 * entire flow and zeroes it on every exit.  Returns 0 on success or a
 * non-zero exit code that wyctl propagates up to main().
 *
 * `reset_mode' selects between the mfa_enrolled and mfa_reset audit
 * action strings; the persisted row is identical in both cases.
 */
static int
wyctl_mfa_run_enroll_flow (wyl_policy_store_t *store, const gchar *subject,
    gboolean reset_mode)
{
  WylTotpEnrollment enr = { 0 };
  enr.subject_id = g_strdup (subject);
  enr.last_verified_step = INT64_MIN;
  enr.enrolled_at = (gint64) (g_get_real_time () / G_USEC_PER_SEC);

  g_autoptr (GError) error = NULL;
  wyrelog_error_t rc = wyl_totp_generate_seed (enr.secret, sizeof enr.secret,
          &error);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: totp seed generation failed: %s\n",
        wyrelog_error_string (rc));
    wyl_totp_enrollment_clear (&enr);
    return 1;
  }

  g_autofree gchar *base32_secret = NULL;
  rc = wyl_totp_base32_encode (enr.secret, sizeof enr.secret, &base32_secret,
          &error);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: base32 encode failed: %s\n", wyrelog_error_string (rc));
    wyl_totp_enrollment_clear (&enr);
    return 1;
  }

  g_autofree gchar *otpauth = wyctl_mfa_build_otpauth_uri (subject,
          base32_secret);

  /* Secret-bearing output goes to stdout in a key=value format so an
   * operator can pipe it into a parser, but the help text warns
   * against piping to logs. */
  g_print ("otpauth_uri=%s\n", otpauth);
  g_print ("secret_base32=%s\n", base32_secret);
  /* Flush so the operator (and the test harness reading stdout) sees
   * the secret before we block on stdin. */
  (void) fflush (stdout);

  /* The prompt itself is interactive UX, not machine-parsed output:
   * route it to stderr so piping stdout still leaves a visible
   * prompt. */
  g_printerr ("Enter the current 6-digit code from the authenticator app: ");
  (void) fflush (stderr);

  guint code = 0;
  if (!wyctl_mfa_read_six_digit_code (&code)) {
    g_printerr ("\nwyctl: aborted (no valid code supplied; no enrollment "
        "written)\n");
    wyl_totp_enrollment_clear (&enr);
    return 1;
  }

  gint64 now_secs = (gint64) (g_get_real_time () / G_USEC_PER_SEC);
  guint64 matched_step = 0;
  gboolean matched = wyl_totp_code_matches (enr.secret, sizeof enr.secret,
          now_secs, code, &matched_step, &error);
  if (!matched) {
    g_printerr ("wyctl: code did not match; no enrollment written\n");
    g_clear_error (&error);
    wyl_totp_enrollment_clear (&enr);
    return 1;
  }
  /* Set the replay watermark to the verified step so the daemon
   * cannot accept the same code again on the very first verify. */
  enr.last_verified_step = (gint64) matched_step;

  /* Atomicity wrapper: the post-verify happy path performs up to four
   * mutations (enrollment insert, mfa_enrolled audit row, plus the
   * bootstrap auto-revoke's direct-permission mutation and the
   * permission-state FSM transition).  Wrap them in a single outer
   * savepoint so any partial failure rolls back the entire enrollment
   * — otherwise a prefix failure could leave the bootstrap admin
   * enrolled while wr.login.skip_mfa was still armed, creating an
   * auth-bypass window until the operator re-ran enroll.
   *
   * SQLite savepoints with the same name nest as a stack: each inner
   * `SAVEPOINT wyrelog_policy_mutation' (issued by the helpers below)
   * pushes a new frame, and the matching RELEASE / ROLLBACK TO pops
   * only that inner frame, leaving our outer frame intact.  See the
   * commit-5 atomicity test for the same primitive used in
   * apply_principal_failure. */
  rc = wyl_mfa_enrollment_commit (store, &enr, subject, NULL, "wyctl",
          reset_mode);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: enrollment mutation failed: %s\n",
        wyrelog_error_string (rc));
    wyl_totp_enrollment_clear (&enr);
    return 1;
  }

  g_print ("status=enrolled subject=%s enrollment_id=%s\n", subject,
      enr.id_uuidv7);
  wyl_totp_enrollment_clear (&enr);
  return 0;
}

static int
wyctl_mfa_validate_common_options (const WyctlMfaOptions *opts)
{
  if (opts->subject == NULL || opts->subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (opts->store_path == NULL || opts->store_path[0] == '\0') {
    g_printerr ("wyctl: missing --store\n");
    return 2;
  }
  return 0;
}

static gchar *
wyctl_mfa_json_string (const gchar *json, const gchar *name)
{
  g_autofree gchar *needle = g_strdup_printf ("\"%s\":\"", name);
  const gchar *start = strstr (json, needle);
  if (start == NULL)
    return NULL;
  start += strlen (needle);
  const gchar *end = strchr (start, '"');
  if (end == NULL || end == start)
    return NULL;
  return g_strndup (start, (gsize) (end - start));
}

/*
 * POST JSON to the daemon within TIMEOUT_MS.  *OUT_UNANSWERED is set when
 * no complete response arrived (refused, timed out or cut off), which is
 * the case where the daemon may have acted without wyctl learning of it.
 */
static int
wyctl_mfa_online_post (const WyctlOptions *global_opts, const gchar *daemon_url, const gchar *path,
    const gchar *access_token, const gchar *json, guint timeout_ms,
    gchar **out_body, gboolean *out_unanswered)
{
  if (out_body == NULL || out_unanswered == NULL)
    return 1;
  g_clear_pointer (out_body, g_free);
  *out_unanswered = FALSE;
  gint64 now = g_get_real_time () / G_USEC_PER_SEC;
  g_autofree gchar *route = g_strdup_printf
        ("%s?tenant=%s&guard_timestamp=%" G_GINT64_FORMAT
          "&guard_loc_class=public&guard_risk=0", path, WYL_TENANT_DEFAULT, now);
  g_autofree gchar *uri = build_daemon_path_uri (daemon_url, route);
  g_autoptr (SoupMessage) msg = soup_message_new ("POST", uri);
  if (msg == NULL
      || !wyl_client_human_url_is_allowed (daemon_url, global_opts->allow_remote_http)
      || !wyl_client_url_has_same_origin (daemon_url, soup_message_get_uri (msg)))
    return 1;
  soup_message_add_flags (msg, SOUP_MESSAGE_NO_REDIRECT);
  g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
          access_token);
  soup_message_headers_replace (soup_message_get_request_headers (msg),
      "Authorization", authorization);
  g_autoptr (GBytes) request = g_bytes_new (json, strlen (json));
  soup_message_set_request_body_from_bytes (msg, "application/json", request);
  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (SoupSession) session = soup_session_new ();
  wyl_client_apply_transport (session, daemon_url, global_opts->allow_remote_http,
      global_opts->tls_database);
  g_autoptr (GError) error = NULL;
  g_autoptr (GBytes) response = wyctl_send_and_read_bounded (session, msg,
          timeout_ms, &error);
  if (response == NULL) {
    g_printerr ("wyctl: online MFA request failed: %s\n", error->message);
    *out_unanswered = TRUE;
    return 1;
  }
  gsize size = 0;
  gpointer raw = g_bytes_unref_to_data (g_steal_pointer (&response), &size);
  if (size > 16 * 1024) {
    if (raw != NULL)
      sodium_memzero (raw, size);
    g_free (raw);
    g_printerr ("wyctl: online MFA response exceeded size limit\n");
    return 1;
  }
  gchar *terminated = g_malloc (size + 1);
  if (size > 0)
    memcpy (terminated, raw, size);
  terminated[size] = '\0';
  if (raw != NULL)
    sodium_memzero (raw, size);
  g_free (raw);
  *out_body = terminated;
  guint status = soup_message_get_status (msg);
  if (status < 200 || status >= 300) {
    g_printerr ("wyctl: online MFA request failed (HTTP %u): %s\n", status,
        *out_body);
    return 1;
  }
  return 0;
}

static int
wyctl_mfa_run_online_enroll (const WyctlOptions *global_opts,
    const WyctlMfaOptions *opts)
{
  g_autofree gchar *daemon_url = wyctl_resolve_string_option
        (global_opts->daemon_url, global_opts->settings, "daemon-url");
  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  g_autofree gchar *access_token = NULL;
  int rc = load_access_token_file (opts->access_token_file, &access_token);
  if (rc != 0)
    return rc;
  g_autoptr (GString) start_json = g_string_new ("{\"subject\":");
  append_json_string (start_json, opts->subject);
  g_string_append_c (start_json, '}');
  g_autoptr (WyctlSensitiveChar) start_body = NULL;
  gboolean unanswered = FALSE;
  if (wyctl_mfa_online_post (global_opts, daemon_url, "/auth/mfa/enroll/start",
      access_token, start_json->str, timeout_ms, &start_body,
      &unanswered) != 0) {
    /* At most a pending challenge exists, and the daemon replaces it on
     * this session's next start. */
    if (unanswered)
      g_printerr ("wyctl: no enrollment secret was received; re-running the "
          "same command is safe\n");
    return 1;
  }
  g_autofree gchar *challenge = wyctl_mfa_json_string (start_body,
          "challenge");
  g_autoptr (WyctlSensitiveChar) uri = wyctl_mfa_json_string (start_body,
          "otpauth_uri");
  g_autoptr (WyctlSensitiveChar) secret = wyctl_mfa_json_string (start_body,
          "secret_base32");
  if (challenge == NULL || uri == NULL || secret == NULL) {
    g_printerr ("wyctl: invalid online MFA response\n");
    return 1;
  }
  g_print ("otpauth_uri=%s\nsecret_base32=%s\n", uri, secret);
  (void) fflush (stdout);
  g_printerr ("Enter the current 6-digit code from the authenticator app: ");
  (void) fflush (stderr);
  guint code = 0;
  if (!wyctl_mfa_read_six_digit_code (&code)) {
    g_printerr ("\nwyctl: aborted (no valid code supplied)\n");
    return 1;
  }
  gchar code_text[WYL_TOTP_DIGITS + 1];
  g_snprintf (code_text, sizeof code_text, "%06u", code);
  g_autoptr (GString) confirm_json = g_string_new ("{\"challenge\":");
  append_json_string (confirm_json, challenge);
  g_string_append (confirm_json, ",\"code\":");
  append_json_string (confirm_json, code_text);
  g_string_append_c (confirm_json, '}');
  sodium_memzero (code_text, sizeof code_text);
  g_autoptr (WyctlSensitiveChar) confirm_body = NULL;
  rc = wyctl_mfa_online_post (global_opts, daemon_url, "/auth/mfa/enroll/confirm",
          access_token, confirm_json->str, timeout_ms, &confirm_body,
          &unanswered);
  sodium_memzero (confirm_json->str, confirm_json->len);
  if (rc != 0) {
    /* The daemon may have committed the factor.  The challenge is spent
     * either way, and it refuses a second enrollment, so a re-run tells. */
    if (unanswered)
      g_printerr ("wyctl: the enrollment outcome is unknown; keep this "
          "authenticator entry and re-run the same command: HTTP 409 "
          "mfa_already_enrolled then means this entry is enrolled\n");
    return rc;
  }
  g_print ("status=enrolled subject=%s\n", opts->subject);
  return 0;
}

static int
run_mfa_enroll (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlMfaOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Principal subject id to enroll", "SUBJECT"},
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Policy store path (SQLite file)", "PATH"},
    {"keyprovider", 0, 0, G_OPTION_ARG_STRING, &opts.keyprovider_path,
     "Optional KeyProvider spec for encrypted stores", "SPEC"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer token file for online enrollment", "PATH"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new
        ("- enroll a subject for TOTP MFA. Output is sensitive: do NOT pipe "
          "stdout to logs.");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected mfa enroll argument: %s\n", argv[1]);
    return 2;
  }

  /* Resolve --store and --keyprovider from CLI / GSettings (CLI wins;
   * empty falls back to the default-policy-store / default-keyprovider
   * keys), then transfer the resolved values to the option holder used by
   * downstream validation/open. */
  gboolean online = opts.access_token_file != NULL &&
      opts.access_token_file[0] != '\0';
  gboolean explicit_store = opts.store_path != NULL
      && opts.store_path[0] != '\0';
  gboolean explicit_keyprovider = opts.keyprovider_path != NULL
      && opts.keyprovider_path[0] != '\0';
  g_autofree gchar *store_path =
      online ? g_strdup (opts.
          store_path) : wyctl_resolve_string_option (opts.store_path,
          global_opts->settings,
          "default-policy-store");
  g_autofree gchar *keyprovider_path = online ?
      g_strdup (opts.keyprovider_path) :
      wyctl_resolve_string_option (opts.keyprovider_path,
          global_opts->settings, "default-keyprovider");
  g_clear_pointer (&opts.store_path, g_free);
  opts.store_path = g_steal_pointer (&store_path);
  g_clear_pointer (&opts.keyprovider_path, g_free);
  opts.keyprovider_path = g_steal_pointer (&keyprovider_path);

  if (online) {
    if (explicit_store || explicit_keyprovider) {
      g_printerr ("wyctl: online enrollment cannot be combined with --store "
          "or --keyprovider\n");
      return 2;
    }
    if (opts.subject == NULL || opts.subject[0] == '\0') {
      g_printerr ("wyctl: missing --subject\n");
      return 2;
    }
    return wyctl_mfa_run_online_enroll (global_opts, &opts);
  }

  int validate_rc = wyctl_mfa_validate_common_options (&opts);
  if (validate_rc != 0)
    return validate_rc;

  g_autoptr (wyl_policy_store_t) store = NULL;
  wyrelog_error_t rc = wyctl_mfa_open_store (&opts, &store);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: open store failed: %s\n", wyrelog_error_string (rc));
    return 1;
  }
  return wyctl_mfa_run_enroll_flow (store, opts.subject, FALSE);
}

static int
run_mfa_reset (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlMfaOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Principal subject id to reset", "SUBJECT"},
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Policy store path (SQLite file)", "PATH"},
    {"keyprovider", 0, 0, G_OPTION_ARG_STRING, &opts.keyprovider_path,
     "Optional KeyProvider spec for encrypted stores", "SPEC"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new
        ("- reset a subject's TOTP enrollment: deletes the prior row, then "
          "runs the enroll flow.");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected mfa reset argument: %s\n", argv[1]);
    return 2;
  }

  /* Resolve --store and --keyprovider from CLI / GSettings (CLI wins;
   * empty falls back to the default-policy-store / default-keyprovider
   * keys), then transfer the resolved values to the option holder used by
   * downstream validation/open. */
  g_autofree gchar *store_path = wyctl_resolve_string_option (opts.store_path,
          global_opts->settings, "default-policy-store");
  g_autofree gchar *keyprovider_path =
      wyctl_resolve_string_option (opts.keyprovider_path,
          global_opts->settings, "default-keyprovider");
  g_clear_pointer (&opts.store_path, g_free);
  opts.store_path = g_steal_pointer (&store_path);
  g_clear_pointer (&opts.keyprovider_path, g_free);
  opts.keyprovider_path = g_steal_pointer (&keyprovider_path);

  int validate_rc = wyctl_mfa_validate_common_options (&opts);
  if (validate_rc != 0)
    return validate_rc;

  g_autoptr (wyl_policy_store_t) store = NULL;
  wyrelog_error_t rc = wyctl_mfa_open_store (&opts, &store);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: open store failed: %s\n", wyrelog_error_string (rc));
    return 1;
  }
  /* Reset semantics: delete the existing enrollment row first.  If the
   * follow-on enroll is aborted, the subject ends up unenrolled — the
   * operator was explicit about resetting and the documented contract
   * is that the prior enrollment is gone the moment they confirm. */
  rc = wyl_policy_store_totp_enrollment_delete (store, opts.subject);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: prior enrollment delete failed: %s\n",
        wyrelog_error_string (rc));
    return 1;
  }
  return wyctl_mfa_run_enroll_flow (store, opts.subject, TRUE);
}

static int
run_mfa (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing mfa command (enroll | reset)\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "enroll") == 0)
    return run_mfa_enroll (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "reset") == 0)
    return run_mfa_reset (global_opts, argc - 1, argv + 1);

  g_printerr ("wyctl: unknown mfa command: %s\n", argv[1]);
  return 2;
}

/* Borrowed const spec strings threaded to the recovery factory callbacks as
 * factory.data. The callbacks fire multiple times (the probe opens both roots;
 * recover re-opens), so each call mints a brand-new keyprovider from its spec
 * and hands it to the store under the open-ownership contract. */
typedef struct
{
  const gchar *from_spec;
  const gchar *to_spec;
} WyctlKeyRecoveryData;

/* Mints a fresh, single-use provider option set from one spec. Never reuses a
 * keyprovider across calls: the callbacks are invoked once per retained root
 * and the state is consumed under wyl_policy_store_open_with_options()
 * ownership rules. Returns WYRELOG_E_IO without leaking on an unreadable spec. */
static wyrelog_error_t
wyctl_key_recovery_make_opts (const gchar *spec,
    wyl_policy_store_open_options_t *out_opts)
{
  wyl_keyprovider_file_t *keyprovider =
      wyl_keyprovider_file_new_from_spec (spec);
  if (keyprovider == NULL)
    return WYRELOG_E_IO;
  *out_opts = (wyl_policy_store_open_options_t) {
    .keyprovider_vtable =
        wyl_keyprovider_file_get_vtable (),.keyprovider_state =
        keyprovider,.keyprovider_state_free =
        (void (*)(gpointer)) wyl_keyprovider_file_free,.require_encrypted =
        TRUE,
  };
  return WYRELOG_E_OK;
}

static wyrelog_error_t
wyctl_key_recovery_make_old (gpointer data,
    wyl_policy_store_open_options_t *out_opts)
{
  const WyctlKeyRecoveryData *fd = data;
  return wyctl_key_recovery_make_opts (fd->from_spec, out_opts);
}

static wyrelog_error_t
wyctl_key_recovery_make_new (gpointer data,
    wyl_policy_store_open_options_t *out_opts)
{
  const WyctlKeyRecoveryData *fd = data;
  return wyctl_key_recovery_make_opts (fd->to_spec, out_opts);
}

/* Preflight: mint the spec once, free it, and report readability. */
static gboolean
wyctl_key_spec_is_readable (const gchar *spec)
{
  wyl_keyprovider_file_t *keyprovider =
      wyl_keyprovider_file_new_from_spec (spec);
  if (keyprovider == NULL)
    return FALSE;
  wyl_keyprovider_file_free (keyprovider);
  return TRUE;
}

/* Validates the --store/--from-keyprovider/--to-keyprovider triple shared by
 * the recovery subcommands, preflight-checks both specs, and wires the
 * recovery factory to borrowed spec pointers in *out_data. Returns 0 on
 * success; otherwise the process exit code (2 usage, 1 unreadable) after
 * printing a diagnostic. */
static int
wyctl_key_recovery_validate (const WyctlKeyOptions *opts,
    WyctlKeyRecoveryData *out_data,
    wyl_policy_rotation_recovery_factory_t *out_factory)
{
  if (opts->store_path == NULL || opts->store_path[0] == '\0') {
    g_printerr ("wyctl: missing --store\n");
    return 2;
  }
  if (opts->from_keyprovider_path == NULL
      || opts->from_keyprovider_path[0] == '\0') {
    g_printerr ("wyctl: missing --from-keyprovider\n");
    return 2;
  }
  if (opts->to_keyprovider_path == NULL || opts->to_keyprovider_path[0] == '\0') {
    g_printerr ("wyctl: missing --to-keyprovider\n");
    return 2;
  }
  if (!wyctl_key_spec_is_readable (opts->from_keyprovider_path)) {
    g_printerr ("wyctl: current keyprovider unreadable\n");
    return 1;
  }
  if (!wyctl_key_spec_is_readable (opts->to_keyprovider_path)) {
    g_printerr ("wyctl: new keyprovider unreadable\n");
    return 1;
  }
  out_data->from_spec = opts->from_keyprovider_path;
  out_data->to_spec = opts->to_keyprovider_path;
  *out_factory = (wyl_policy_rotation_recovery_factory_t) {
    .make_old_opts = wyctl_key_recovery_make_old,.make_new_opts =
        wyctl_key_recovery_make_new,.data = out_data,
  };
  return 0;
}

static const gchar *
wyctl_key_state_string (WylPolicyRotationRecoveryState state)
{
  switch (state) {
    case WYL_POLICY_ROTATION_RECOVERY_OLD:
      return "old";
    case WYL_POLICY_ROTATION_RECOVERY_NEW:
      return "new";
    case WYL_POLICY_ROTATION_RECOVERY_AMBIGUOUS:
    default:
      return "ambiguous";
  }
}

static const gchar *
wyctl_key_intent_string (WylPolicyRotationIntentStatusState intent)
{
  switch (intent) {
    case WYL_POLICY_ROTATION_INTENT_STATUS_PENDING:
      return "pending";
    case WYL_POLICY_ROTATION_INTENT_STATUS_COMMITTED:
      return "committed";
    case WYL_POLICY_ROTATION_INTENT_STATUS_ABSENT:
    default:
      return "absent";
  }
}

/* Presentation of the safe next action. FINALIZE_NEW with no residual intent
 * sidecar means the new root is fully authoritative and nothing remains to
 * recover: present it as `none' so the operator can retire the old root. Any
 * FINALIZE_NEW that still has a residual sidecar is surfaced as `finalize-new'. */
static const gchar *
wyctl_key_action_string (const WylPolicyRotationRecoveryProbeResult *probe,
    WylPolicyRotationRecoveryAction action)
{
  switch (action) {
    case WYL_POLICY_ROTATION_RECOVERY_RESUME_OLD:
      return "resume-old";
    case WYL_POLICY_ROTATION_RECOVERY_FINALIZE_NEW:
      return (probe->intent_state == WYL_POLICY_ROTATION_INTENT_STATUS_ABSENT)
          ? "none" : "finalize-new";
    case WYL_POLICY_ROTATION_RECOVERY_NONE:
      return "none";
    case WYL_POLICY_ROTATION_RECOVERY_FAIL_CLOSED:
    default:
      return "fail-closed";
  }
}

/* Read-only crash-recovery probe over an encrypted store using the retained
 * from/to provider roots. Renders only non-secret probe fields. */
static int
run_key_status_recovery (const WyctlKeyOptions *opts)
{
  WyctlKeyRecoveryData data = { 0 };
  wyl_policy_rotation_recovery_factory_t factory = { 0 };
  int vrc = wyctl_key_recovery_validate (opts, &data, &factory);
  if (vrc != 0)
    return vrc;

  WylPolicyRotationRecoveryProbeResult probe = { 0 };
  WylPolicyRotationRecoveryAction action =
      WYL_POLICY_ROTATION_RECOVERY_FAIL_CLOSED;
  wyrelog_error_t rc = wyl_policy_store_rotation_recovery_status
        (opts->store_path, &factory, &probe, &action);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: key status failed: %s\n", wyrelog_error_string (rc));
    return 1;
  }

  const gchar *action_str = wyctl_key_action_string (&probe, action);
  /* `none' covers two distinct clean states: a settled old root with no
   * rotation in flight (keep the old provider) and a fully-rotated new root
   * that is already sealed under the new provider (keep the new provider).
   * Reporting `old' for the latter would send an operator to provision the
   * old key against a store they can no longer open, so key on the state. */
  const gchar *required_roots;
  if (g_strcmp0 (action_str, "none") == 0)
    required_roots =
        (probe.state == WYL_POLICY_ROTATION_RECOVERY_NEW) ? "new" : "old";
  else
    required_roots = "both";
  gboolean retire_old = (probe.state == WYL_POLICY_ROTATION_RECOVERY_NEW
      && g_strcmp0 (action_str, "none") == 0);

  gchar old_hex[65];
  gchar new_hex[65];
  sodium_bin2hex (old_hex, sizeof old_hex, probe.old_provider_id,
      sizeof probe.old_provider_id);
  sodium_bin2hex (new_hex, sizeof new_hex, probe.new_provider_id,
      sizeof probe.new_provider_id);

  g_print ("state=%s\n", wyctl_key_state_string (probe.state));
  g_print ("intent-state=%s\n", wyctl_key_intent_string (probe.intent_state));
  if (probe.intent_state != WYL_POLICY_ROTATION_INTENT_STATUS_ABSENT) {
    gchar txn[WYL_ID_STRING_BUF];
    if (wyl_id_format (&probe.transaction_id, txn, sizeof txn) == WYRELOG_E_OK)
      g_print ("transaction-id=%s\n", txn);
  }
  g_print ("old-generation=%" G_GUINT64_FORMAT "  new-generation=%"
      G_GUINT64_FORMAT "\n", probe.old_generation, probe.new_generation);
  g_print ("old-provider-id=%s  new-provider-id=%s\n", old_hex, new_hex);
  g_print ("old-root-authenticated=%s  new-root-authenticated=%s\n",
      probe.old_root_authenticated ? "yes" : "no",
      probe.new_root_authenticated ? "yes" : "no");
  g_print ("safe-next-action=%s\n", action_str);
  g_print ("required-roots=%s\n", required_roots);
  g_print ("retire-old-root=%s\n", retire_old ? "yes" : "no");
  return 0;
}

static int
run_key_status (gint argc, gchar **argv)
{
  g_auto (WyctlKeyOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"keyprovider", 0, 0, G_OPTION_ARG_STRING, &opts.keyprovider_path,
     "Policy KeyProvider spec: systemd-creds:NAME or file:PATH", "SPEC"},
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Encrypted policy store path (rotation recovery status)", "PATH"},
    {"from-keyprovider", 0, 0, G_OPTION_ARG_STRING,
     &opts.from_keyprovider_path, "Current Policy KeyProvider spec", "SPEC"},
    {"to-keyprovider", 0, 0, G_OPTION_ARG_STRING,
     &opts.to_keyprovider_path, "New Policy KeyProvider spec", "SPEC"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog key status");
  g_option_context_add_main_entries (context, entries, NULL);

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected key status argument: %s\n", argv[1]);
    return 2;
  }

  /* Recovery-status mode: --store selects the crash-recovery probe over an
   * encrypted store using the retained from/to provider roots. */
  if (opts.store_path != NULL && opts.store_path[0] != '\0')
    return run_key_status_recovery (&opts);

  /* Back-compat readiness mode: a lone --keyprovider probes a single spec. */
  if (opts.keyprovider_path == NULL || opts.keyprovider_path[0] == '\0') {
    g_printerr ("wyctl: missing --keyprovider\n");
    return 2;
  }

  g_autoptr (wyl_keyprovider_file_t) keyprovider =
      wyl_keyprovider_file_new_from_spec (opts.keyprovider_path);
  if (keyprovider == NULL) {
    g_printerr ("wyctl: keyprovider unreadable\n");
    return 1;
  }
  const wyl_keyprovider_vtable_t *vt = wyl_keyprovider_file_get_vtable ();
  if (vt->probe (keyprovider) != WYRELOG_E_OK) {
    g_printerr ("wyctl: keyprovider invalid\n");
    return 1;
  }

  g_print ("status=ready type=%s bytes=%u\n",
      wyl_keyprovider_file_get_source_name (keyprovider),
      (guint) WYCTL_KEYPROVIDER_FILE_BYTES);
  return 0;
}

static int
run_key_rotate (gint argc, gchar **argv)
{
  g_auto (WyctlKeyOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Encrypted policy store path", "PATH"},
    {"from-keyprovider", 0, 0, G_OPTION_ARG_STRING,
     &opts.from_keyprovider_path, "Current Policy KeyProvider spec", "SPEC"},
    {"to-keyprovider", 0, 0, G_OPTION_ARG_STRING,
     &opts.to_keyprovider_path, "New Policy KeyProvider spec", "SPEC"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- rotate encrypted policy store key material");
  g_option_context_add_main_entries (context, entries, NULL);

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected key rotate argument: %s\n", argv[1]);
    return 2;
  }
  if (opts.store_path == NULL || opts.store_path[0] == '\0') {
    g_printerr ("wyctl: missing --store\n");
    return 2;
  }
  if (opts.from_keyprovider_path == NULL
      || opts.from_keyprovider_path[0] == '\0') {
    g_printerr ("wyctl: missing --from-keyprovider\n");
    return 2;
  }
  if (opts.to_keyprovider_path == NULL || opts.to_keyprovider_path[0] == '\0') {
    g_printerr ("wyctl: missing --to-keyprovider\n");
    return 2;
  }

  wyl_keyprovider_file_t *from_keyprovider =
      wyl_keyprovider_file_new_from_spec (opts.from_keyprovider_path);
  if (from_keyprovider == NULL) {
    g_printerr ("wyctl: current keyprovider unreadable\n");
    return 1;
  }
  wyl_keyprovider_file_t *to_keyprovider =
      wyl_keyprovider_file_new_from_spec (opts.to_keyprovider_path);
  if (to_keyprovider == NULL) {
    wyl_keyprovider_file_free (from_keyprovider);
    g_printerr ("wyctl: new keyprovider unreadable\n");
    return 1;
  }

  const wyl_keyprovider_vtable_t *vt = wyl_keyprovider_file_get_vtable ();
  wyl_policy_store_open_options_t old_opts = {
    .keyprovider_vtable = vt,
    .keyprovider_state = from_keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  wyl_policy_store_open_options_t new_opts = {
    .keyprovider_vtable = vt,
    .keyprovider_state = to_keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  wyrelog_error_t rc = wyl_policy_store_rotate_keyprovider (opts.store_path,
          &old_opts, &new_opts);
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: key rotation failed: %s\n", wyrelog_error_string (rc));
    return 1;
  }

  g_print ("status=rotated store=%s\n", opts.store_path);
  return 0;
}

/* Idempotently drives an interrupted keyprovider rotation to a single clean
 * root. A thin delegation over wyl_policy_store_rotation_recover(): parse and
 * validate args, build the recovery factory, delegate, map exit codes. */
static int
run_key_recover (gint argc, gchar **argv)
{
  g_auto (WyctlKeyOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Encrypted policy store path", "PATH"},
    {"from-keyprovider", 0, 0, G_OPTION_ARG_STRING,
     &opts.from_keyprovider_path, "Current Policy KeyProvider spec", "SPEC"},
    {"to-keyprovider", 0, 0, G_OPTION_ARG_STRING,
     &opts.to_keyprovider_path, "New Policy KeyProvider spec", "SPEC"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new
        ("- recover an interrupted policy store key rotation");
  g_option_context_add_main_entries (context, entries, NULL);

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected key recover argument: %s\n", argv[1]);
    return 2;
  }

  WyctlKeyRecoveryData data = { 0 };
  wyl_policy_rotation_recovery_factory_t factory = { 0 };
  int vrc = wyctl_key_recovery_validate (&opts, &data, &factory);
  if (vrc != 0)
    return vrc;

  wyrelog_error_t rc =
      wyl_policy_store_rotation_recover (opts.store_path, &factory);
  if (rc == WYRELOG_E_OK) {
    g_print ("status=recovered store=%s\n", opts.store_path);
    return 0;
  }
  if (rc == WYRELOG_E_POLICY) {
    g_printerr ("wyctl: key recovery fail-closed: ambiguous or contradictory "
        "rotation state; both provider roots retained, operator action "
        "required\n");
    return 1;
  }
  g_printerr ("wyctl: key recovery failed: %s\n", wyrelog_error_string (rc));
  return 1;
}

static int
run_key (gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing key command\n");
    return 2;
  }

  if (g_strcmp0 (argv[1], "status") == 0)
    return run_key_status (argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "rotate") == 0)
    return run_key_rotate (argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "recover") == 0 || g_strcmp0 (argv[1], "resume") == 0)
    return run_key_recover (argc - 1, argv + 1);

  g_printerr ("wyctl: unknown key command: %s\n", argv[1]);
  return 2;
}

static int
read_mfa_code (gchar **out_code)
{
  if (out_code == NULL)
    return 2;
  *out_code = NULL;
  gchar buffer[32] = { 0 };
#ifdef G_OS_WIN32
  gboolean tty = _isatty (_fileno (stdin)) != 0;
  HANDLE console = GetStdHandle (STD_INPUT_HANDLE);
  DWORD original_mode = 0;
  gboolean restore = FALSE;
  if (tty) {
    if (console == INVALID_HANDLE_VALUE ||
        !GetConsoleMode (console, &original_mode) ||
        !SetConsoleMode (console, original_mode & ~ENABLE_ECHO_INPUT))
      return 2;
    restore = TRUE;
    g_printerr ("MFA code: ");
  }
  gboolean read_ok = fgets (buffer, sizeof buffer, stdin) != NULL;
  if (restore) {
    (void) SetConsoleMode (console, original_mode);
    g_printerr ("\n");
  }
#else
  gboolean tty = isatty (STDIN_FILENO);
  struct termios original = { 0 };
  gboolean restore = FALSE;
  if (tty) {
    if (tcgetattr (STDIN_FILENO, &original) != 0)
      return 2;
    struct termios hidden = original;
    hidden.c_lflag &= (tcflag_t) ~ECHO;
    if (tcsetattr (STDIN_FILENO, TCSAFLUSH, &hidden) != 0)
      return 2;
    restore = TRUE;
    g_printerr ("MFA code: ");
  }
  gboolean read_ok = fgets (buffer, sizeof buffer, stdin) != NULL;
  if (restore) {
    (void) tcsetattr (STDIN_FILENO, TCSAFLUSH, &original);
    g_printerr ("\n");
  }
#endif
  if (!read_ok) {
    sodium_memzero (buffer, sizeof buffer);
    return 2;
  }
  g_strchomp (buffer);
  if (strlen (buffer) != 6 || strspn (buffer, "0123456789") != 6) {
    sodium_memzero (buffer, sizeof buffer);
    return 2;
  }
  *out_code = g_strdup (buffer);
  sodium_memzero (buffer, sizeof buffer);
  return *out_code != NULL ? 0 : 2;
}

static int
check_login_token_output (const gchar *option, const gchar *path)
{
  WyctlTokenFileStatus status = wyctl_token_file_check_available (path);
  if (status == WYCTL_TOKEN_FILE_OK)
    return 0;
  if (status == WYCTL_TOKEN_FILE_ALREADY_EXISTS)
    g_printerr ("wyctl: --%s already exists: %s\n", option, path);
  else if (status == WYCTL_TOKEN_FILE_UNSAFE_PARENT)
    g_printerr ("wyctl: --%s has an unsafe parent directory: %s\n",
        option, path);
  else if (status == WYCTL_TOKEN_FILE_PERMISSION_DENIED)
    g_printerr ("wyctl: permission denied checking --%s: %s\n", option,
        path);
  else
    g_printerr ("wyctl: unable to check --%s: %s\n", option, path);
  return 2;
}

static void
emit_login_token_publication_error (WyctlTokenFileStatus status,
    const gchar *failed_path, const gchar *access_path,
    const gchar *refresh_path)
{
  const gchar *path = failed_path != NULL ? failed_path : "(unknown path)";
  switch (status) {
    case WYCTL_TOKEN_FILE_ALREADY_EXISTS:
      g_printerr ("wyctl: token-file publication failed: output already "
          "exists: %s; server logout was attempted; use unused output "
          "paths for the next login\n", path);
      return;
    case WYCTL_TOKEN_FILE_UNSAFE_PARENT:
    case WYCTL_TOKEN_FILE_SYMLINK:
      g_printerr ("wyctl: token-file publication failed: unsafe parent "
          "directory or symlink: %s; server logout was attempted\n", path);
      return;
    case WYCTL_TOKEN_FILE_PERMISSION_DENIED:
    case WYCTL_TOKEN_FILE_PERMISSIONS_TOO_BROAD:
      g_printerr ("wyctl: token-file publication failed: permission denied: "
          "%s; server logout was attempted\n", path);
      return;
    case WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN:
      g_printerr ("wyctl: token-file publication durability uncertain; "
          "server logout was attempted; inspect both output files before "
          "retrying: %s, %s\n", access_path, refresh_path);
      return;
    case WYCTL_TOKEN_FILE_IO:
      g_printerr ("wyctl: token-file publication failed: I/O error: %s; "
          "server logout was attempted\n", path);
      return;
    case WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS:
      g_printerr ("wyctl: token-file publication failed: I/O error and an "
          "incomplete file remains: %s; delete it; server logout was "
          "attempted\n", path);
      return;
    default:
      g_printerr ("wyctl: token-file publication failed: invalid output: "
          "%s; server logout was attempted\n", path);
      return;
  }
}

static int
run_auth_login (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlHumanAuthOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Login subject", "SUBJECT"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Tenant to authenticate in", "TENANT"},
    {"token-output", 0, 0, G_OPTION_ARG_STRING, &opts.token_output,
     "Protected access-token output path", "PATH"},
    {"refresh-token-output", 0, 0, G_OPTION_ARG_STRING,
     &opts.refresh_token_output, "Protected refresh-token output path", "PATH"},
    {"skip-mfa", 0, 0, G_OPTION_ARG_NONE, &opts.skip_mfa,
     "Request daemon-authorized MFA bypass", NULL},
    {NULL}
  };
  g_autoptr (GOptionContext) context = g_option_context_new ("login");
  g_autoptr (GError) error = NULL;
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_strict_posix (context, TRUE);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc != 1 || opts.subject == NULL || opts.subject[0] == '\0'
      || opts.tenant == NULL || opts.tenant[0] == '\0'
      || opts.token_output == NULL || opts.token_output[0] == '\0'
      || opts.refresh_token_output == NULL
      || opts.refresh_token_output[0] == '\0') {
    g_printerr ("wyctl: login requires --subject, --tenant, --token-output, "
        "and --refresh-token-output\n");
    return 2;
  }
  g_autofree gchar *access_path = g_canonicalize_filename
        (opts.token_output, NULL);
  g_autofree gchar *refresh_path = g_canonicalize_filename
        (opts.refresh_token_output, NULL);
  if (g_strcmp0 (access_path, refresh_path) == 0) {
    g_printerr ("wyctl: access and refresh token paths must differ\n");
    return 2;
  }
  if (check_login_token_output ("token-output", access_path) != 0
      || check_login_token_output ("refresh-token-output", refresh_path) != 0)
    return 2;
  g_autofree gchar *daemon_url = wyctl_resolve_string_option
        (global_opts->daemon_url, global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_arg = wyctl_resolve_uint_option_as_string
        (global_opts->timeout_ms_arg, global_opts->settings,
          "default-timeout-ms");
  guint timeout_ms = 0;
  if (daemon_url == NULL || !daemon_url_is_valid (daemon_url)
      || !wyl_client_human_url_is_allowed (daemon_url, global_opts->allow_remote_http)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  if (!parse_timeout_ms (timeout_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK)
    return 1;
  wyl_client_set_timeout_ms (client, timeout_ms);
  wyrelog_error_t rc = opts.skip_mfa
      ? wyl_client_login_skip_mfa_for_tenant (client, opts.subject, opts.tenant)
      : wyl_client_login_for_tenant (client, opts.subject, opts.tenant);
  if (rc != WYRELOG_E_OK) {
    g_autofree gchar *code = wyl_client_dup_last_error_code (client);
    g_printerr ("wyctl: login failed: %s\n", code != NULL ? code : "login_failed");
    return 1;
  }
  g_autofree gchar *principal_state = wyl_client_dup_principal_state (client);
  if (!opts.skip_mfa && g_strcmp0 (principal_state, "mfa_required") == 0) {
    g_autofree gchar *code = NULL;
    if (read_mfa_code (&code) != 0) {
      g_printerr ("wyctl: MFA code input failed; retry login\n");
      return 1;
    }
    rc = wyl_client_mfa_verify (client, code);
    sodium_memzero (code, strlen (code));
    if (rc != WYRELOG_E_OK) {
      g_autofree gchar *code = wyl_client_dup_last_error_code (client);
      g_printerr ("wyctl: MFA verification failed: %s; retry login\n",
          code != NULL ? code : "mfa_verify_failed");
      return 1;
    }
  }
  g_autofree gchar *access = wyl_client_dup_access_token (client);
  g_autofree gchar *refresh = wyl_client_dup_refresh_token (client);
  if (access == NULL || refresh == NULL) {
    g_printerr ("wyctl: login returned no token pair\n");
    return 1;
  }
  const gchar *failed_path = NULL;
  WyctlTokenFileStatus status = wyctl_token_file_write_pair_protected
        (refresh_path, refresh, strlen (refresh), access_path, access,
          strlen (access), &failed_path);
  sodium_memzero (access, strlen (access));
  sodium_memzero (refresh, strlen (refresh));
  if (status != WYCTL_TOKEN_FILE_OK) {
    (void) wyl_client_logout (client);
    emit_login_token_publication_error (status, failed_path, access_path,
        refresh_path);
    return 1;
  }
  return 0;
}

static int
run_auth_refresh (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlHumanAuthOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Tenant bound to the access token", "TENANT"},
    {"token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Protected access-token file", "PATH"},
    {"refresh-token-file", 0, 0, G_OPTION_ARG_STRING,
     &opts.refresh_token_file, "Protected refresh-token file", "PATH"},
    {NULL}
  };
  g_autoptr (GOptionContext) context = g_option_context_new ("refresh");
  g_autoptr (GError) error = NULL;
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_strict_posix (context, TRUE);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc != 1 || opts.tenant == NULL || opts.access_token_file == NULL
      || opts.refresh_token_file == NULL) {
    g_printerr ("wyctl: refresh requires --tenant, --token-file, and "
        "--refresh-token-file; --token-file may name a missing access file "
        "after interrupted login publication\n");
    return 2;
  }
  if (token_paths_alias (opts.access_token_file, opts.refresh_token_file)) {
    g_printerr ("wyctl: access and refresh token paths must differ\n");
    return 2;
  }
  g_autofree gchar *daemon_url = wyctl_resolve_string_option
        (global_opts->daemon_url, global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_arg = wyctl_resolve_uint_option_as_string
        (global_opts->timeout_ms_arg, global_opts->settings,
          "default-timeout-ms");
  guint timeout_ms = 0;
  if (daemon_url == NULL || !daemon_url_is_valid (daemon_url)
      || !wyl_client_human_url_is_allowed (daemon_url, global_opts->allow_remote_http)
      || !parse_timeout_ms (timeout_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid daemon URL or timeout\n");
    return 2;
  }
  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WyctlTokenFileLock) lock = NULL;
  if (wyctl_token_file_lock_refresh (opts.refresh_token_file, &lock)
      != WYCTL_TOKEN_FILE_OK) {
    g_printerr ("wyctl: unable to lock refresh-token file\n");
    return 1;
  }
  g_autofree gchar *access = NULL;
  g_autofree gchar *refresh = NULL;
  WyctlTokenFileStatus access_read = wyctl_token_file_read
        (opts.access_token_file, &access);
  gboolean access_missing = access_read == WYCTL_TOKEN_FILE_NOT_FOUND;
  if ((!access_missing && (access_read != WYCTL_TOKEN_FILE_OK
      || !normalize_access_token_file (access,
      access != NULL ? strlen (access) : 0)))
      || wyctl_token_file_read (opts.refresh_token_file, &refresh)
      != WYCTL_TOKEN_FILE_OK || !normalize_access_token_file (refresh,
      refresh != NULL ? strlen (refresh) : 0)) {
    if (access != NULL)
      sodium_memzero (access, strlen (access));
    if (refresh != NULL)
      sodium_memzero (refresh, strlen (refresh));
    g_printerr ("wyctl: unable to read protected token files\n");
    return 1;
  }
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK
      || (!access_missing && wyl_client_set_bearer_credentials
        (client, access, opts.tenant) != WYRELOG_E_OK)
      || wyl_client_set_refresh_token (client, refresh) != WYRELOG_E_OK) {
    if (access != NULL)
      sodium_memzero (access, strlen (access));
    sodium_memzero (refresh, strlen (refresh));
    return 1;
  }
  wyl_client_set_timeout_ms (client, timeout_ms);
  wyrelog_error_t rc = wyl_client_token_refresh (client);
  if (access != NULL)
    sodium_memzero (access, strlen (access));
  sodium_memzero (refresh, strlen (refresh));
  if (rc != WYRELOG_E_OK) {
    g_autofree gchar *code = wyl_client_dup_last_error_code (client);
    g_printerr ("wyctl: refresh failed: %s; do not retry automatically; login may "
        "be required\n", code != NULL ? code : "refresh_failed");
    return 1;
  }
  g_autofree gchar *new_access = wyl_client_dup_access_token (client);
  g_autofree gchar *new_refresh = wyl_client_dup_refresh_token (client);
  if (new_access == NULL || new_refresh == NULL)
    return 1;
  /* A replace that cannot remove its temporary names it: that file may hold
   * part or all of the new token. */
  g_autofree gchar *refresh_leftover = NULL;
  WyctlTokenFileStatus status = wyctl_token_file_replace_protected
        (opts.refresh_token_file, new_refresh, strlen (new_refresh),
          &refresh_leftover);
  sodium_memzero (new_refresh, strlen (new_refresh));
  if (status != WYCTL_TOKEN_FILE_OK) {
    sodium_memzero (new_access, strlen (new_access));
    g_printerr ("wyctl: refresh rotated at daemon but local refresh-token "
        "publication failed; do not retry; login may be required\n");
    if (status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS
        && refresh_leftover != NULL)
      g_printerr ("wyctl: a temporary file holding the new refresh token "
          "remains at %s; delete it\n", refresh_leftover);
    return 1;
  }
  g_autofree gchar *access_leftover = NULL;
  status = access_missing
      ? wyctl_token_file_write_protected (opts.access_token_file,
          new_access, strlen (new_access))
      : wyctl_token_file_replace_protected (opts.access_token_file,
          new_access, strlen (new_access), &access_leftover);
  sodium_memzero (new_access, strlen (new_access));
  if (status != WYCTL_TOKEN_FILE_OK) {
    /* A leftover would be read as a present access file next time, so it
     * must be deleted before another refresh can recover the pair. */
    if (access_missing && status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS)
      g_printerr ("wyctl: refresh token was saved; access-file creation "
          "failed and an incomplete file remains at %s; delete it, then "
          "refresh again\n", opts.access_token_file);
    else if (access_missing)
      g_printerr ("wyctl: refresh token was saved; access-file creation "
          "failed, so another refresh can recover the missing access file\n");
    else {
      g_printerr ("wyctl: refresh token was saved; old access token remains "
          "usable and another refresh can recover the access file\n");
      if (status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS
          && access_leftover != NULL)
        g_printerr ("wyctl: a temporary file holding the new access token "
            "remains at %s; delete it\n", access_leftover);
    }
    return 1;
  }
  return 0;
}

static int
run_auth_logout (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlHumanAuthOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant,
     "Tenant bound to the access token", "TENANT"},
    {"token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Protected access-token file", "PATH"},
    {"refresh-token-file", 0, 0, G_OPTION_ARG_STRING,
     &opts.refresh_token_file, "Protected refresh-token file", "PATH"},
    {NULL}
  };
  g_autoptr (GOptionContext) context = g_option_context_new ("logout");
  g_autoptr (GError) error = NULL;
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_strict_posix (context, TRUE);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc != 1 || opts.tenant == NULL || opts.access_token_file == NULL
      || opts.refresh_token_file == NULL) {
    g_printerr ("wyctl: logout requires --tenant, --token-file, and "
        "--refresh-token-file\n");
    return 2;
  }
  if (token_paths_alias (opts.access_token_file, opts.refresh_token_file)) {
    g_printerr ("wyctl: access and refresh token paths must differ\n");
    return 2;
  }
  g_autofree gchar *daemon_url = wyctl_resolve_string_option
        (global_opts->daemon_url, global_opts->settings, "daemon-url");
  if (daemon_url == NULL || !daemon_url_is_valid (daemon_url)
      || !wyl_client_human_url_is_allowed (daemon_url, global_opts->allow_remote_http)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  /* #1324: logout read neither --timeout-ms nor default-timeout-ms. */
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  if (!wyctl_check_proxy_environment ())
    return 1;
  g_autoptr (WyctlTokenFileLock) lock = NULL;
  if (wyctl_token_file_lock_refresh (opts.refresh_token_file, &lock)
      != WYCTL_TOKEN_FILE_OK) {
    g_printerr ("wyctl: unable to lock refresh-token file\n");
    return 1;
  }
  g_autofree gchar *access = NULL;
  if (wyctl_token_file_read (opts.access_token_file, &access)
      != WYCTL_TOKEN_FILE_OK || !normalize_access_token_file
        (access, access != NULL ? strlen (access) : 0)) {
    if (access != NULL)
      sodium_memzero (access, strlen (access));
    g_printerr ("wyctl: unable to read protected access-token file\n");
    return 1;
  }
  g_autoptr (WylClient) client = NULL;
  if (wyctl_new_client (global_opts, daemon_url, &client) != WYRELOG_E_OK
      || wyl_client_set_bearer_credentials (client, access, opts.tenant)
      != WYRELOG_E_OK) {
    sodium_memzero (access, strlen (access));
    return 1;
  }
  sodium_memzero (access, strlen (access));
  wyl_client_set_timeout_ms (client, timeout_ms);
  wyrelog_error_t rc = wyl_client_logout (client);
  if (rc != WYRELOG_E_OK) {
    g_autofree gchar *code = wyl_client_dup_last_error_code (client);
    g_printerr ("wyctl: logout failed: %s; local token files were retained\n",
        code != NULL ? code : "logout_failed");
    /* #1333: a refused bearer follows both a logout that already revoked
     * the session and an access token that merely expired; only refresh
     * tells them apart. */
    if (wyctl_remote_outcome_unknown (client, rc))
      g_printerr ("wyctl: the logout outcome is unknown; re-run the same "
          "command with a larger --timeout-ms\n");
    else if (wyl_client_get_last_http_status (client) == 401
        && g_strcmp0 (code, "logout_auth_required") == 0)
      g_printerr ("wyctl: the access token was refused; run auth refresh "
          "with the same files: refresh_auth_required means no session is "
          "left and both files can be deleted, a successful refresh means "
          "it is live, so log out again\n");
    return 1;
  }
  WyctlTokenFileStatus refresh_status = wyctl_token_file_remove_protected
        (opts.refresh_token_file);
  WyctlTokenFileStatus access_status = refresh_status == WYCTL_TOKEN_FILE_OK
      ? wyctl_token_file_remove_protected (opts.access_token_file)
      : WYCTL_TOKEN_FILE_IO;
  if (refresh_status != WYCTL_TOKEN_FILE_OK
      || access_status != WYCTL_TOKEN_FILE_OK) {
    g_printerr ("wyctl: server logout succeeded; local token-file cleanup "
        "was incomplete\n");
    return 1;
  }
  return 0;
}

static int
run_auth (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing auth command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "service-token") == 0)
    return run_auth_credential_token (global_opts, argc - 1, argv + 1, FALSE);
  if (g_strcmp0 (argv[1], "data-token") == 0)
    return run_auth_credential_token (global_opts, argc - 1, argv + 1, TRUE);
  if (g_strcmp0 (argv[1], "login") == 0)
    return run_auth_login (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "refresh") == 0)
    return run_auth_refresh (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "logout") == 0)
    return run_auth_logout (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown auth command: %s\n", argv[1]);
  return 2;
}

/* Print the non-secret escrow handoff receipt as one key=value line. The
 * credential material never reaches the CLI: it is published out-of-band to
 * the owner-only escrow file, so we emit only the receipt fields and a note.
 * Receipt string fields can be NULL on non-delivered/pending states, so guard
 * every %s with a "-" placeholder. */
static void
print_service_credential_receipt (const
    WylClientServiceCredentialHandoffReceipt *receipt)
{
  const gchar *state = receipt->state != NULL ? receipt->state : "-";
  const gchar *request_id =
      receipt->request_id != NULL ? receipt->request_id : "-";
  const gchar *credential_id =
      receipt->credential_id != NULL ? receipt->credential_id : "-";
  const gchar *destination =
      receipt->destination != NULL ? receipt->destination : "-";
  const gchar *publication_receipt_id =
      receipt->publication_receipt_id != NULL ?
      receipt->publication_receipt_id : "-";

  g_print ("state=%s request_id=%s credential_id=%s generation=%"
      G_GUINT64_FORMAT " destination=%s publication_receipt_id=%s "
      "delivered=%s\n", state, request_id, credential_id, receipt->generation,
      destination, publication_receipt_id, receipt->delivered ? "yes" : "no");
  g_printerr ("wyctl: one-time secret delivered out-of-band to the owner-only "
      "escrow publication file; it is never printed here\n");
}

/* Resolve the request id: use --request-id when given, otherwise mint a fresh
 * canonical id into |buf| (which must be at least WYL_REQUEST_ID_STRING_BUF
 * bytes). Returns the id to use, or NULL on mint failure. */
static const gchar *
service_credential_resolve_request_id (const gchar *request_id_arg,
    gchar *buf, gsize buf_len)
{
  if (request_id_arg != NULL && request_id_arg[0] != '\0')
    return request_id_arg;
  if (wyl_request_id_new (buf, buf_len) != WYRELOG_E_OK)
    return NULL;
  return buf;
}

/* Issue and rotate replay under the same id.  Recover only reads what the
 * daemon recorded for the id; when it has nothing, or the daemon has no
 * operation store to ask, the same command with the same id is the way on
 * (#1332).  Reconcile is named on its own line as the way to give the
 * attempt up, never as a retry (#1448): when the id never committed it
 * closes the id for good, and run while the attempt is still in flight it
 * makes that attempt fail (#1270).  Its target is the issue's subject or the
 * credential the rotate supersedes. */
static void
wyctl_print_credential_unknown (const gchar *verb, const gchar *request_id,
    const gchar *tenant, const gchar *target)
{
  const gchar *target_flag = g_strcmp0 (verb, "issue") == 0
      ? "--subject" : "--credential-id";
  g_printerr ("wyctl: the service-credential %s outcome is unknown; `wyctl "
      "service-credential recover --request-id %s --tenant %s` reports what "
      "the daemon recorded for it, and if it finds no such operation, or the "
      "daemon offers no recover, re-run the same command with --request-id "
      "%s, never a new id\n", verb, request_id, tenant, request_id);
  g_printerr ("wyctl: to abandon the attempt instead, and only once it can "
      "no longer be running on the daemon, never right away, run `wyctl "
      "service-credential reconcile --operation %s --request-id %s %s %s "
      "--tenant %s` with the token and guard options; if the id never "
      "committed, that closes it for good, every later issue or rotate with "
      "it is refused, and a new attempt needs a new id, and if it did "
      "commit, reconcile reports the credential and undoes nothing\n", verb,
      request_id, target_flag, target, tenant);
}

static int
run_service_credential_issue (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Service subject id", "SUBJECT_ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"destination", 0, 0, G_OPTION_ARG_STRING, &opts.destination,
     "Escrow publication destination", "NAME"},
    {"expires-at-us", 0, 0, G_OPTION_ARG_STRING, &opts.expires_at_us_arg,
     "Publication expiry, absolute epoch microseconds (> 0)", "US"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Idempotency request id (default: minted)", "ID"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential issue");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential issue argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.subject == NULL || opts.subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (opts.destination == NULL || opts.destination[0] == '\0') {
    g_printerr ("wyctl: missing --destination\n");
    return 2;
  }
  gint64 expires_at_us = 0;
  if (!parse_nonnegative_int64 (opts.expires_at_us_arg, &expires_at_us) ||
      expires_at_us <= 0) {
    g_printerr ("wyctl: invalid --expires-at-us\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  gchar request_id_buf[WYL_REQUEST_ID_STRING_BUF];
  const gchar *request_id = service_credential_resolve_request_id
        (opts.request_id, request_id_buf, sizeof request_id_buf);
  if (request_id == NULL) {
    g_printerr ("wyctl: unable to mint request id\n");
    return 2;
  }

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  WylClientServiceCredentialIssueRequest request = {
    .subject_id = opts.subject,
    .tenant_id = tenant,
    .request_id = request_id,
    .destination = opts.destination,
    .expires_at_us = expires_at_us,
  };
  g_auto (WylClientServiceCredentialHandoffReceipt) receipt = { 0 };
  wyrelog_error_t rc = wyl_client_service_credential_issue (client, &request,
          guard_timestamp, opts.guard_loc_class, guard_risk, &receipt);
  /* Handoff conflicts use the documented definite-refusal exit status. */
  int exit_rc = fact_remote_exit (client, "service-credential issue",
          rc == WYRELOG_E_CONFLICT
          && wyl_client_get_last_http_status (client) == 409
          ? WYRELOG_E_POLICY : rc, "service_credential_issue_failed");
  wyctl_print_service_request_id (client, rc, "service-credential issue",
      request_id);
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    wyctl_print_credential_unknown ("issue", request_id, tenant,
        opts.subject);
  if (exit_rc == 0)
    print_service_credential_receipt (&receipt);
  return exit_rc;
}

static int
run_service_credential_rotate (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"credential-id", 0, 0, G_OPTION_ARG_STRING, &opts.credential_id,
     "Credential id to rotate", "CREDENTIAL_ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"destination", 0, 0, G_OPTION_ARG_STRING, &opts.destination,
     "Escrow publication destination", "NAME"},
    {"expires-at-us", 0, 0, G_OPTION_ARG_STRING, &opts.expires_at_us_arg,
     "Publication expiry, absolute epoch microseconds (> 0)", "US"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Idempotency request id (default: minted)", "ID"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential rotate");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential rotate argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.credential_id == NULL || opts.credential_id[0] == '\0') {
    g_printerr ("wyctl: missing --credential-id\n");
    return 2;
  }
  if (opts.destination == NULL || opts.destination[0] == '\0') {
    g_printerr ("wyctl: missing --destination\n");
    return 2;
  }
  gint64 expires_at_us = 0;
  if (!parse_nonnegative_int64 (opts.expires_at_us_arg, &expires_at_us) ||
      expires_at_us <= 0) {
    g_printerr ("wyctl: invalid --expires-at-us\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  gchar request_id_buf[WYL_REQUEST_ID_STRING_BUF];
  const gchar *request_id = service_credential_resolve_request_id
        (opts.request_id, request_id_buf, sizeof request_id_buf);
  if (request_id == NULL) {
    g_printerr ("wyctl: unable to mint request id\n");
    return 2;
  }

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServiceCredentialHandoffReceipt) receipt = { 0 };
  wyrelog_error_t rc = wyl_client_service_credential_rotate_for_tenant (client,
          opts.credential_id, request_id, opts.destination, expires_at_us,
          tenant, guard_timestamp, opts.guard_loc_class, guard_risk, &receipt);
  /* Handoff conflicts use the documented definite-refusal exit status. */
  int exit_rc = fact_remote_exit (client, "service-credential rotate",
          rc == WYRELOG_E_CONFLICT
          && wyl_client_get_last_http_status (client) == 409
          ? WYRELOG_E_POLICY : rc, "service_credential_rotate_failed");
  wyctl_print_service_request_id (client, rc, "service-credential rotate",
      request_id);
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    wyctl_print_credential_unknown ("rotate", request_id, tenant,
        opts.credential_id);
  if (exit_rc == 0)
    print_service_credential_receipt (&receipt);
  return exit_rc;
}

/* Print one non-secret service principal as a single key=value line. The
 * subject_id / display_name / state DTO fields can be NULL, so guard each
 * %s with a "-" placeholder. */
static void
print_service_principal_row (const WylClientServicePrincipal *principal)
{
  const gchar *subject_id =
      principal->subject_id != NULL ? principal->subject_id : "-";
  const gchar *display_name =
      principal->display_name != NULL ? principal->display_name : "-";
  const gchar *state = principal->state != NULL ? principal->state : "-";
  g_print ("subject_id=%s display_name=%s state=%s\n", subject_id,
      display_name, state);
}

static int
run_service_principal_create (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServicePrincipalOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Service subject id", "SUBJECT_ID"},
    {"display-name", 0, 0, G_OPTION_ARG_STRING, &opts.display_name,
     "Human-readable display name", "NAME"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-principal create");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-principal create argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.subject == NULL || opts.subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (opts.display_name == NULL || opts.display_name[0] == '\0') {
    g_printerr ("wyctl: missing --display-name\n");
    return 2;
  }
  if (!service_principal_tenant_is_supported (opts.tenant))
    return 2;
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg,
          WYL_TENANT_DEFAULT, access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServicePrincipal) principal = { 0 };
  wyrelog_error_t rc = wyl_client_service_principal_create (client,
          opts.subject, opts.display_name, guard_timestamp, opts.guard_loc_class,
          guard_risk, &principal);
  int exit_rc = fact_remote_exit (client, "service-principal create", rc,
          "service_principal_create_failed");
  /* A repeat answers service_principal_exists once it exists (#1332). */
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the service-principal create outcome is unknown; "
        "repeating the same command is safe, service_principal_exists then "
        "means the principal exists, and `wyctl service-principal list` "
        "shows its state\n");
  if (exit_rc == 0)
    print_service_principal_row (&principal);
  return exit_rc;
}

static int
run_service_principal_list (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServicePrincipalOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-principal list");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-principal list argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (!service_principal_tenant_is_supported (opts.tenant))
    return 2;
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg,
          WYL_TENANT_DEFAULT, access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServicePrincipalList) list = { 0 };
  wyrelog_error_t rc = wyl_client_service_principal_list (client,
          guard_timestamp, opts.guard_loc_class, guard_risk, &list);
  int exit_rc = fact_remote_exit (client, "service-principal list", rc,
          "service_principal_list_failed");
  if (exit_rc == 0) {
    for (gsize i = 0; i < list.len; i++)
      print_service_principal_row (&list.items[i]);
  }
  return exit_rc;
}

static int
run_service_principal_disable (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServicePrincipalOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Service subject to disable", "SUBJECT_ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Caller idempotency key", "REQUEST_ID"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-principal disable");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-principal disable argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.subject == NULL || opts.subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (!service_principal_tenant_is_supported (opts.tenant))
    return 2;
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg,
          WYL_TENANT_DEFAULT, access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  gchar request_id_buf[WYL_REQUEST_ID_STRING_BUF];
  const gchar *request_id = service_credential_resolve_request_id
        (opts.request_id, request_id_buf, sizeof request_id_buf);
  if (request_id == NULL) {
    g_printerr ("wyctl: failed to mint --request-id\n");
    return 5;
  }
  g_auto (WylClientServicePrincipal) principal = { 0 };
  wyrelog_error_t rc =
      wyl_client_service_principal_disable_with_request_id (client,
          opts.subject, request_id, guard_timestamp, opts.guard_loc_class,
          guard_risk, &principal);
  int exit_rc = fact_remote_exit (client, "service-principal disable", rc,
          "service_principal_disable_failed");
  wyctl_print_service_request_id (client, rc, "service-principal disable",
      request_id);
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the service-principal disable outcome is unknown; "
        "repeat the same command with --request-id %s, not a new id, and "
        "`wyctl service-principal list` shows whether it is disabled\n",
        request_id);
  if (exit_rc == 0)
    g_print ("subject_id=%s disabled=yes\n", opts.subject);
  return exit_rc;
}

static int
run_service_principal (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing service-principal command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "create") == 0)
    return run_service_principal_create (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "list") == 0)
    return run_service_principal_list (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "disable") == 0)
    return run_service_principal_disable (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown service-principal command: %s\n", argv[1]);
  return 2;
}

/*
 * wyctl service-management arm (#1269): arm wr.service_principal.manage and
 * wr.service_credential.manage for the bearer's own session, which every
 * service-principal and service-credential command needs first.  The scope
 * is always the caller's own session, so the command takes no tenant and no
 * request id.
 */
static int
run_service_management_arm (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServicePrincipalOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-management arm");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-management arm argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg,
          WYL_TENANT_DEFAULT, access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  wyrelog_error_t rc = wyl_client_service_management_authority_arm (client,
          guard_timestamp, opts.guard_loc_class, guard_risk);
  int exit_rc = fact_remote_exit (client, "service-management arm", rc,
          "service_management_arm_failed");
  if (exit_rc == 0) {
    g_print ("service_management_authority=armed\n");
    return 0;
  }
  /* An armed authority is verified, not written again, so a repeat is
   * harmless. */
  if (wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the arm outcome is unknown; repeating the same "
        "command is safe; if it fails again, check the daemon log\n");
  return exit_rc;
}

static int
run_service_management (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing service-management command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "arm") == 0)
    return run_service_management_arm (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown service-management command: %s\n", argv[1]);
  return 2;
}

/* Print one non-secret service credential row as a single key=value line.
 * String DTO fields (credential_id / subject_id / state / rotated_from_id)
 * can be NULL, so guard each %s with a "-" placeholder; the numeric fields
 * are always present. generation is guint64; the *_at_us timestamps are
 * gint64. No secret material is ever carried by this DTO. */
static void
print_service_credential_row (const WylClientServiceCredential *credential)
{
  const gchar *credential_id =
      credential->credential_id != NULL ? credential->credential_id : "-";
  const gchar *subject_id =
      credential->subject_id != NULL ? credential->subject_id : "-";
  const gchar *state = credential->state != NULL ? credential->state : "-";
  const gchar *rotated_from_id =
      credential->rotated_from_id != NULL ? credential->rotated_from_id : "-";

  g_print ("credential_id=%s subject_id=%s generation=%" G_GUINT64_FORMAT
      " state=%s created_at_us=%" G_GINT64_FORMAT " expires_at_us=%"
      G_GINT64_FORMAT " revoked_at_us=%" G_GINT64_FORMAT
      " rotated_from_id=%s\n", credential_id, subject_id,
      credential->generation, state, credential->created_at_us,
      credential->expires_at_us, credential->revoked_at_us, rotated_from_id);
}

static int
run_service_credential_list (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Service subject whose credentials to list", "SUBJECT_ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential list");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential list argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.subject == NULL || opts.subject[0] == '\0') {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServiceCredentialList) list = { 0 };
  wyrelog_error_t rc = wyl_client_service_credential_list_for_tenant (client,
          opts.subject, tenant, guard_timestamp, opts.guard_loc_class, guard_risk,
          &list);
  int exit_rc = fact_remote_exit (client, "service-credential list", rc,
          "service_credential_list_failed");
  if (exit_rc == 0) {
    for (gsize i = 0; i < list.len; i++)
      print_service_credential_row (&list.items[i]);
  }
  return exit_rc;
}

static int
run_service_credential_revoke (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"credential-id", 0, 0, G_OPTION_ARG_STRING, &opts.credential_id,
     "Credential id to revoke", "CREDENTIAL_ID"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Idempotency request id (default: minted)", "ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential revoke");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential revoke argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.credential_id == NULL || opts.credential_id[0] == '\0') {
    g_printerr ("wyctl: missing --credential-id\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  gchar request_id_buf[WYL_REQUEST_ID_STRING_BUF];
  const gchar *request_id = service_credential_resolve_request_id
        (opts.request_id, request_id_buf, sizeof request_id_buf);
  if (request_id == NULL) {
    g_printerr ("wyctl: unable to mint request id\n");
    return 2;
  }

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServiceCredential) credential = { 0 };
  wyrelog_error_t rc = wyl_client_service_credential_revoke_for_tenant (client,
          opts.credential_id, request_id, tenant, guard_timestamp,
          opts.guard_loc_class, guard_risk, &credential);
  int exit_rc = fact_remote_exit (client, "service-credential revoke", rc,
          "service_credential_revoke_failed");
  wyctl_print_service_request_id (client, rc, "service-credential revoke",
      request_id);
  if (exit_rc != 0 && wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the service-credential revoke outcome is unknown; "
        "repeat the same command with --request-id %s, not a new id, and the "
        "line it then prints shows the credential's state\n", request_id);
  if (exit_rc == 0) {
    const gchar *credential_id =
        credential.credential_id != NULL ? credential.credential_id : "-";
    const gchar *state = credential.state != NULL ? credential.state : "-";
    const gchar *revoked_by =
        credential.revoked_by != NULL ? credential.revoked_by : "-";
    g_print ("credential_id=%s state=%s revoked_by=%s revoked_at_us=%"
        G_GINT64_FORMAT "\n", credential_id, state, revoked_by,
        credential.revoked_at_us);
  }
  return exit_rc;
}

/* Display map over the #475 client reconcile-operation enum. This is a
 * read-only view over an existing client enum, not a new domain state
 * machine; unknown values render as "-". */
static const gchar *service_credential_operation_string
  (WylClientServiceCredentialOperationReconcileOperation op)
{
  switch (op) {
    case WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE:
      return "issue";
    case WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ROTATE:
      return "rotate";
    default:
      return "-";
  }
}

/* Print one non-secret durable service-credential operation record as a single
 * key=value line. Every field is drawn from the daemon's strict non-secret
 * allow-list, so no secret warning is needed. String fields may be NULL and
 * are guarded with "-"; operation is an enum rendered via the display map and
 * is never NULL-guarded. The recovery field is emitted only when
 * |with_recovery| is TRUE (status-list entries never carry it). */
static void
print_service_credential_operation_row
  (const WylClientServiceCredentialOperationStatusEntry * e,
    gboolean with_recovery)
{
  const gchar *request_id = e->request_id != NULL ? e->request_id : "-";
  const gchar *state = e->state != NULL ? e->state : "-";
  const gchar *destination = e->destination != NULL ? e->destination : "-";
  const gchar *successor_credential_id =
      e->successor_credential_id != NULL ? e->successor_credential_id : "-";

  g_print ("request_id=%s operation=%s state=%s destination=%s"
      " successor_credential_id=%s expected_generation=%" G_GUINT64_FORMAT
      " successor_generation=%" G_GUINT64_FORMAT " created_at_us=%"
      G_GINT64_FORMAT " updated_at_us=%" G_GINT64_FORMAT " expires_at_us=%"
      G_GINT64_FORMAT, request_id,
      service_credential_operation_string (e->operation), state, destination,
      successor_credential_id, e->expected_generation, e->successor_generation,
      e->created_at_us, e->updated_at_us, e->expires_at_us);
  if (with_recovery) {
    const gchar *recovery = e->recovery != NULL ? e->recovery : "-";
    g_print (" recovery=%s", recovery);
  }
  g_print ("\n");
}

static int
run_service_credential_recover (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Durable operation request id to recover", "ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential recover");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential recover argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.request_id == NULL || opts.request_id[0] == '\0') {
    g_printerr ("wyctl: missing --request-id\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServiceCredentialOperationStatusEntry) entry = { 0 };
  wyrelog_error_t rc =
      wyl_client_service_credential_operation_recover_for_tenant (client,
          tenant, opts.request_id, guard_timestamp, opts.guard_loc_class,
          guard_risk, &entry);
  int exit_rc = fact_remote_exit (client, "service-credential recover", rc,
          "service_credential_recover_failed");
  if (exit_rc == 0)
    print_service_credential_operation_row (&entry, TRUE);
  return exit_rc;
}

/* Print a reconcile verdict.  A closed id refuses every later attempt, so
 * say that a new one needs a new id. */
static void
print_service_credential_reconcile_result (const gchar *request_id,
    const gchar *operation,
    const WylClientServiceCredentialOperationReconcileResult *result)
{
  gboolean committed = result->kind ==
      WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_COMMITTED;
  g_print ("request_id=%s operation=%s result=%s credential_id=%s "
      "generation=%" G_GUINT64_FORMAT "\n", request_id, operation,
      committed ? "committed" : "not_committed_terminal",
      committed && result->credential_id != NULL ? result->credential_id : "-",
      result->generation);
  if (!committed)
    g_printerr ("wyctl: request_id %s never committed and is now closed; "
        "a new attempt needs a new --request-id\n", request_id);
}

static int
run_service_credential_reconcile (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"operation", 0, 0, G_OPTION_ARG_STRING, &opts.operation,
     "Operation the request id was sent for: issue or rotate", "OPERATION"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Request id of the attempt to reconcile", "ID"},
    {"subject", 0, 0, G_OPTION_ARG_STRING, &opts.subject,
     "Service subject id the issue was for", "SUBJECT_ID"},
    {"credential-id", 0, 0, G_OPTION_ARG_STRING, &opts.credential_id,
     "Credential id the rotate was for", "CREDENTIAL_ID"},
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential reconcile");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential reconcile argument: "
        "%s\n", argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  if (opts.operation == NULL || opts.operation[0] == '\0') {
    g_printerr ("wyctl: missing --operation\n");
    return 2;
  }
  gboolean issue = g_strcmp0 (opts.operation, "issue") == 0;
  if (!issue && g_strcmp0 (opts.operation, "rotate") != 0) {
    g_printerr ("wyctl: invalid --operation: %s (issue or rotate)\n",
        opts.operation);
    return 2;
  }
  /* Reconciling closes an id nobody committed, so never mint one. */
  if (opts.request_id == NULL || opts.request_id[0] == '\0') {
    g_printerr ("wyctl: missing --request-id\n");
    return 2;
  }
  if (!wyl_request_id_is_canonical (opts.request_id)) {
    g_printerr ("wyctl: invalid --request-id\n");
    return 2;
  }
  if (issue && (opts.subject == NULL || opts.subject[0] == '\0')) {
    g_printerr ("wyctl: missing --subject\n");
    return 2;
  }
  if (issue && opts.credential_id != NULL) {
    g_printerr ("wyctl: --credential-id is only for --operation rotate\n");
    return 2;
  }
  if (!issue && (opts.credential_id == NULL || opts.credential_id[0] == '\0')) {
    g_printerr ("wyctl: missing --credential-id\n");
    return 2;
  }
  if (!issue && opts.subject != NULL) {
    g_printerr ("wyctl: --subject is only for --operation issue\n");
    return 2;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  /* An issue names its tenant in the target as well, and the daemon refuses
   * one that differs from the query's; a rotate's comes from the stored
   * credential. */
  const WylClientServiceCredentialOperationReconcileRequest request = {
    .operation = issue ?
        WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE :
        WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ROTATE,
    .request_id = opts.request_id,
    .subject_id = issue ? opts.subject : NULL,
    .tenant_id = issue ? tenant : NULL,
    .old_credential_id = issue ? NULL : opts.credential_id,
  };
  g_auto (WylClientServiceCredentialOperationReconcileResult) result = { 0 };
  wyrelog_error_t rc =
      wyl_client_service_credential_operation_reconcile_for_tenant (client,
          tenant, &request, guard_timestamp, opts.guard_loc_class, guard_risk,
          &result);
  /* The client answers a conflict as a verdict; it is no verdict on the
   * target asked about. */
  if (rc == WYRELOG_E_OK && result.kind ==
      WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_OPERATION_REQUEST_CONFLICT){
    g_printerr ("wyctl: service-credential reconcile failed: "
        "operation_request_conflict\n"
        "wyctl: request_id %s is bound to a different operation or target; "
        "do not reuse it for other inputs\n", opts.request_id);
    return 4;
  }
  int exit_rc = fact_remote_exit (client, "service-credential reconcile", rc,
          "service_credential_reconcile_failed");
  if (exit_rc == 0)
    print_service_credential_reconcile_result (opts.request_id,
        opts.operation, &result);
  else if (wyctl_remote_outcome_unknown (client, rc))
    g_printerr ("wyctl: the service-credential reconcile outcome is unknown; "
        "repeat the same command with the same --request-id and target, "
        "which is safe, and the line it then prints is the verdict\n");
  return exit_rc;
}

static int
run_service_credential_status (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlServiceCredentialOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Target tenant",
     "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog service-credential status");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected service-credential status argument: %s\n",
        argv[1]);
    return 2;
  }

  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *tenant = wyctl_resolve_string_option (opts.tenant,
          global_opts->settings, "default-tenant");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (opts.access_token_file,
          global_opts->settings, "access-token-file");

  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;

  g_autoptr (WylClient) client = NULL;
  int client_rc = create_management_client (global_opts, daemon_url, timeout_ms_arg, tenant,
          access_token_file, &client);
  if (client_rc != 0)
    return client_rc;

  g_auto (WylClientServiceCredentialOperationStatusList) list = { 0 };
  wyrelog_error_t rc =
      wyl_client_service_credential_operation_status_list_for_tenant (client,
          tenant, guard_timestamp, opts.guard_loc_class, guard_risk, &list);
  int exit_rc = fact_remote_exit (client, "service-credential status", rc,
          "service_credential_status_failed");
  if (exit_rc == 0) {
    for (gsize i = 0; i < list.n_entries; i++)
      print_service_credential_operation_row (&list.entries[i], FALSE);
  }
  return exit_rc;
}

static int
run_service_credential (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing service-credential command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "issue") == 0)
    return run_service_credential_issue (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "rotate") == 0)
    return run_service_credential_rotate (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "list") == 0)
    return run_service_credential_list (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "revoke") == 0)
    return run_service_credential_revoke (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "recover") == 0)
    return run_service_credential_recover (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "reconcile") == 0)
    return run_service_credential_reconcile (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "status") == 0)
    return run_service_credential_status (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown service-credential command: %s\n", argv[1]);
  return 2;
}

/*
 * Open the encrypted policy store named by --store under an owner-restricted
 * KeyProvider spec, taking it maintenance-exclusive: the offline
 * service-permission-closure tool runs daemon-stopped and pins the store
 * file's own identity under a #371 maintenance lease (fail-closed on
 * symlink/hardlink/owner/mode drift, WYRELOG_E_BUSY when a daemon or peer
 * already holds the store). --keyprovider is mandatory; owner-only file access
 * to the store, key, manifest, and receipt is the only authz boundary. The
 * minted provider is consumed under the open-ownership contract.
 */
static wyrelog_error_t
service_permission_closure_open_store (const
    WyctlServicePermissionClosureOptions *opts, wyl_policy_store_t **out_store)
{
  if (opts->store_path == NULL || opts->store_path[0] == '\0'
      || opts->keyprovider_path == NULL || opts->keyprovider_path[0] == '\0')
    return WYRELOG_E_INVALID;
  wyl_keyprovider_file_t *keyprovider =
      wyl_keyprovider_file_new_from_spec (opts->keyprovider_path);
  if (keyprovider == NULL)
    return WYRELOG_E_IO;
  wyl_policy_store_open_options_t open_opts = {
    .path = opts->store_path,
    .keyprovider_vtable = wyl_keyprovider_file_get_vtable (),
    .keyprovider_state = keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
    .maintenance_exclusive = TRUE,
  };
  return wyl_policy_store_open_with_options (&open_opts, out_store);
}

/* Stable, secret-free progress line: category counts and the authority digest
 * only. Never prints subjects, permissions, scopes, or manifest contents. */
static void
service_permission_closure_print_analysis (const
    WylPolicyPermissionClosureAnalysis *analysis, const gchar *status)
{
  gchar digest[65];
  for (guint i = 0; i < 32; i++)
    g_snprintf (digest + i * 2, 3, "%02x", analysis->digest[i]);
  g_print ("status=%s generation=%" G_GUINT64_FORMAT
      " digest=%s operations=%u unsafe_permissions=%u"
      " dangling_subjects=%u dangling_roles=%u\n", status,
      analysis->generation, digest, analysis->removals->len,
      analysis->unsafe_permission_count, analysis->dangling_subject_count,
      analysis->dangling_role_count);
  sodium_memzero (digest, sizeof digest);
}

/* inspect: read-only. Analyze the persisted closure and, when it is unsafe,
 * write a fresh owner-only canonical removal manifest to --output. Never
 * mutates and never emits subjects/permissions to the log. */
static int
run_service_permission_closure_inspect (gint argc, gchar **argv)
{
  g_auto (WyctlServicePermissionClosureOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Encrypted policy store", "PATH"},
    {"keyprovider", 0, 0, G_OPTION_ARG_STRING, &opts.keyprovider_path,
     "Policy KeyProvider spec", "SPEC"},
    {"output", 0, 0, G_OPTION_ARG_STRING, &opts.output_path,
     "Create owner-only removal manifest", "PATH"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- inspect offline service permission closure");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1 || opts.store_path == NULL || opts.keyprovider_path == NULL
      || opts.output_path == NULL) {
    g_printerr
      ("wyctl: inspect requires --store, --keyprovider, and --output\n");
    return 2;
  }
  wyl_policy_store_t *store = NULL;
  wyrelog_error_t rc = service_permission_closure_open_store (&opts, &store);
  WylPolicyPermissionClosureAnalysis analysis = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_policy_store_analyze_service_permission_closure (store, &analysis);
  if (rc == WYRELOG_E_OK && analysis.removals->len == 0) {
    service_permission_closure_print_analysis (&analysis, "clean");
  } else if (rc == WYRELOG_E_OK) {
    gchar request_id[WYL_REQUEST_ID_STRING_BUF];
    WylServicePermissionManifest manifest = { 0 };
    rc = wyl_request_id_new (request_id, sizeof request_id);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_permission_manifest_from_analysis (&analysis,
              request_id, &manifest);
    if (rc == WYRELOG_E_OK)
      rc = wyl_service_permission_manifest_write_new_owner_only
            (opts.output_path, &manifest);
    if (rc == WYRELOG_E_OK)
      service_permission_closure_print_analysis (&analysis, "manifest_created");
    wyl_service_permission_manifest_clear (&manifest);
  }
  wyl_policy_permission_closure_analysis_clear (&analysis);
  if (store != NULL)
    wyl_policy_store_close (store);
  if (rc != WYRELOG_E_OK)
    g_printerr ("wyctl: service permission closure inspect failed: %s\n",
        wyrelog_error_string (rc));
  return rc == WYRELOG_E_OK ? 0 : 1;
}

/* dry-run and apply share manifest ingestion and store opening. dry-run
 * validates in an always-rolled-back transaction and emits no receipt; apply
 * drives the #371 maintenance write and writes the immutable receipt to
 * --receipt. Both consume the store (the maintenance handle closes it). */
static int
run_service_permission_closure_manifest_command (gboolean apply, gint argc,
    gchar **argv)
{
  g_auto (WyctlServicePermissionClosureOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Encrypted policy store", "PATH"},
    {"keyprovider", 0, 0, G_OPTION_ARG_STRING, &opts.keyprovider_path,
     "Policy KeyProvider spec", "SPEC"},
    {"manifest", 0, 0, G_OPTION_ARG_STRING, &opts.manifest_path,
     "Owner-only canonical removal manifest", "PATH"},
    {"receipt", 0, 0, G_OPTION_ARG_STRING, &opts.receipt_path,
     "Create owner-only durable apply receipt", "PATH"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (apply ?
          "- apply offline service permission closure removals" :
          "- dry-run offline service permission closure removals");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1 || opts.store_path == NULL || opts.keyprovider_path == NULL
      || opts.manifest_path == NULL || (apply && opts.receipt_path == NULL)
      || (!apply && opts.receipt_path != NULL)) {
    g_printerr ("wyctl: %s requires --store, --keyprovider, --manifest%s\n",
        apply ? "apply" : "dry-run", apply ? ", and --receipt" : "");
    return 2;
  }
  WylServicePermissionManifest manifest = { 0 };
  wyrelog_error_t rc = wyl_service_permission_manifest_read_owner_only
        (opts.manifest_path, &manifest);
  wyl_policy_store_t *store = NULL;
  if (rc == WYRELOG_E_OK)
    rc = service_permission_closure_open_store (&opts, &store);
  if (rc == WYRELOG_E_OK && !apply) {
    /* dry-run: adopt consumes the store on every outcome. */
    rc = wyl_service_permission_maintenance_dry_run (store, &manifest);
    store = NULL;
    if (rc == WYRELOG_E_OK)
      g_print ("status=dry_run_valid request_id=%s operations=%u\n",
          manifest.request_id, manifest.operations->len);
  } else if (rc == WYRELOG_E_OK) {
    wyl_policy_service_permission_receipt_t receipt = { 0 };
    rc = wyl_service_permission_maintenance_apply (store, &manifest, &receipt);
    store = NULL;               /* apply always consumes the store */
    if (rc == WYRELOG_E_OK) {
      /* Durable removal is already committed; a failure to persist the receipt
       * leaves no receipt but the change stands. Recover by replaying this
       * exact apply (idempotent by request_id) with a fresh --receipt path. */
      rc = wyl_service_permission_receipt_write_new_owner_only
            (opts.receipt_path, &receipt);
      if (rc != WYRELOG_E_OK)
        g_printerr ("status=RECEIPT_OUTPUT_FAILED request_id=%s audit_id=%s"
            " recovery=\"replay this exact apply with the same manifest and a"
            " fresh --receipt path\"\n", receipt.request_id,
            receipt.audit_id == NULL ? "" : receipt.audit_id);
    }
    if (rc == WYRELOG_E_OK)
      g_print ("status=applied request_id=%s operations=%" G_GUINT64_FORMAT
          " actor=%s audit_id=%s applied_at_us=%" G_GINT64_FORMAT
          " pre_generation=%" G_GUINT64_FORMAT " post_generation=%"
          G_GUINT64_FORMAT "\n", receipt.request_id, receipt.operation_count,
          receipt.actor_identity, receipt.audit_id == NULL ? "" :
          receipt.audit_id, receipt.applied_at_us, receipt.pre_generation,
          receipt.post_generation);
    wyl_policy_service_permission_receipt_clear (&receipt);
  }
  if (store != NULL)
    wyl_policy_store_close (store);
  wyl_service_permission_manifest_clear (&manifest);
  if (rc != WYRELOG_E_OK)
    g_printerr ("wyctl: service permission closure %s failed: %s\n",
        apply ? "apply" : "dry-run", wyrelog_error_string (rc));
  return rc == WYRELOG_E_OK ? 0 : 1;
}

static int
run_service_permission_closure (gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing service-permission-closure command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "inspect") == 0)
    return run_service_permission_closure_inspect (argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "dry-run") == 0)
    return run_service_permission_closure_manifest_command (FALSE,
               argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "apply") == 0)
    return run_service_permission_closure_manifest_command (TRUE,
               argc - 1, argv + 1);
  g_printerr ("wyctl: unknown service-permission-closure command: %s\n",
      argv[1]);
  return 2;
}

/* Build the __wr_default management client every tenant command uses.  A
 * proxy setup failure is a local error here, as in the fact commands. */
static int
create_tenant_client (const WyctlOptions *global_opts,
    const gchar *access_token_file_arg, WylClient **out_client)
{
  g_autofree gchar *daemon_url =
      wyctl_resolve_string_option (global_opts->daemon_url,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (global_opts->timeout_ms_arg,
          global_opts->settings, "default-timeout-ms");
  g_autofree gchar *access_token_file =
      wyctl_resolve_string_option (access_token_file_arg,
          global_opts->settings, "access-token-file");
  int rc = create_fact_client (global_opts, daemon_url, timeout_ms_arg, WYL_TENANT_DEFAULT,
          access_token_file, out_client);
  return rc == 1 ? 2 : rc;
}

static const gchar *const tenant_exit_codes =
    "Tenant management runs as the __wr_default session and needs\n"
    "wr.tenant.manage there for list. Create needs armed wr.tenant.create\n"
    "or wr.tenant.manage and human MFA. Owners may show, transfer and seal.\n"
    "\n"
    "Exit codes:\n"
    "  0: the request succeeded.\n"
    "  2: local arguments, credentials or proxy settings are invalid;\n"
    "     nothing was sent.\n"
    "  3: the daemon rejected the request as invalid (for example an\n"
    "     invalid tenant name).\n"
    "  4: the daemon denied the request by policy or it conflicts with the\n"
    "     tenant's state.\n"
    "  5: busy, transport, internal or unreadable-response failure.\n"
    "  6: authentication failed or is required.";

static int
run_tenant_command (const WyctlOptions *global_opts, gint argc, gchar **argv,
    const gchar *action)
{
  g_auto (WyctlTenantOptions) opts = { 0 };
  gboolean listing = g_strcmp0 (action, "list") == 0;
  gboolean showing = g_strcmp0 (action, "show") == 0;
  gboolean transferring = g_strcmp0 (action, "transfer-owner") == 0;
  gboolean deleting = g_strcmp0 (action, "delete") == 0;
  gboolean sealing = g_strcmp0 (action, "seal") == 0;
  GOptionEntry name_entry[] = {
    {"name", 0, 0, G_OPTION_ARG_STRING, &opts.name, "Tenant name", "TENANT"},
    {NULL}
  };
  GOptionEntry transfer_entries[] = {
    {"to", 0, 0, G_OPTION_ARG_STRING, &opts.to, "New human owner", "SUBJECT"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id, "Transfer request id to repeat", "ID"},
    {NULL}
  };
  GOptionEntry delete_entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.delete_tenant, "Tenant to permanently delete", "TENANT"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id, "Deletion request id to repeat", "ID"},
    {NULL}
  };
  GOptionEntry seal_entries[] = {
    {"confirm", 0, 0, G_OPTION_ARG_NONE, &opts.confirm,
     "Confirm sealing the whole tenant", NULL},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Request id of an earlier seal to repeat", "ID"},
    {NULL}
  };
  GOptionEntry entries[] = {
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  g_autofree gchar *summary = g_strdup_printf ("- tenant %s", action);
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (summary);
  if (!listing)
    g_option_context_add_main_entries (context, name_entry, NULL);
  if (transferring)
    g_option_context_add_main_entries (context, transfer_entries, NULL);
  if (deleting)
    g_option_context_add_main_entries (context, delete_entries, NULL);
  if (sealing)
    g_option_context_add_main_entries (context, seal_entries, NULL);
  g_option_context_add_main_entries (context, entries, NULL);
  g_autofree gchar *description = sealing
      ? g_strconcat ("A sealed tenant refuses every request that names it,\n"
          "and its service credentials stop working.  When a seal's outcome\n"
          "is unknown, repeat it with the printed --request-id; until then\n"
          "the daemon refuses every tenant create, seal and unseal.  After a\n"
          "409 that id can no longer apply: seal again without --request-id\n"
          "if the tenant still needs sealing.\n\n",
          tenant_exit_codes, NULL)
      : g_strdup (tenant_exit_codes);
  g_option_context_set_description (context, description);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected tenant %s argument: %s\n", action,
        argv[1]);
    return 2;
  }
  if (sealing && !opts.confirm) {
    g_printerr ("wyctl: tenant seal closes the whole tenant; pass --confirm\n");
    return 2;
  }
  if (!deleting && opts.delete_tenant != NULL) {
    g_printerr ("wyctl: --tenant is only valid for tenant delete\n"); return 2;
  }
  if (deleting && opts.delete_tenant != NULL) {
    if (opts.name != NULL && g_strcmp0 (opts.name, opts.delete_tenant) != 0) {
      g_printerr ("wyctl: conflicting --name and --tenant\n"); return 2;
    }
    g_free (opts.name); opts.name = g_steal_pointer (&opts.delete_tenant);
  }
  if (!listing && (opts.name == NULL || opts.name[0] == '\0')) {
    g_printerr ("wyctl: missing --name\n");
    return 2;
  }
  if (transferring && (opts.to == NULL || opts.to[0] == '\0')) {
    g_printerr ("wyctl: missing --to\n");
    return 2;
  }
  gchar minted[WYL_REQUEST_ID_STRING_BUF] = "";
  const gchar *request_id = NULL;
  if (sealing || transferring || deleting) {
    if (opts.request_id != NULL) {
      if (!wyl_request_id_is_canonical (opts.request_id)) {
        g_printerr ("wyctl: invalid --request-id\n");
        return 2;
      }
      request_id = opts.request_id;
    } else if (wyl_request_id_new (minted, sizeof minted) == WYRELOG_E_OK) {
      request_id = minted;
    } else {
      g_printerr ("wyctl: unable to mint a request id\n");
      return 2;
    }
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_tenant_client (global_opts, opts.access_token_file,
          &client);
  if (client_rc != 0)
    return client_rc;
  g_autofree gchar *command = g_strdup_printf ("tenant %s", action);

  if (listing) {
    g_auto (WylClientTenantList) tenants = { 0 };
    wyrelog_error_t rc = wyl_client_tenant_list (client, guard_timestamp,
            opts.guard_loc_class, guard_risk, &tenants);
    int exit_rc = fact_remote_exit (client, command, rc,
            "tenant_list_failed");
    if (exit_rc != 0)
      return exit_rc;
    for (gsize i = 0; i < tenants.len; i++) {
      g_autofree gchar *tenant_id =
          g_uri_escape_string (tenants.items[i].tenant_id, NULL, TRUE);
      g_autofree gchar *owner = g_uri_escape_string (tenants.items[i].owner, NULL, TRUE);
      g_print ("tenant=%s owner=%s sealed=%s sealed_by_capacity=%s\n", tenant_id, owner,
          tenants.items[i].sealed ? "true" : "false",
          tenants.items[i].sealed_by_capacity != NULL ? tenants.items[i].sealed_by_capacity : "none");
    }
    return 0;
  }

  if (showing) {
    g_auto (WylClientTenant) info = { 0 };
    wyrelog_error_t rc = wyl_client_tenant_show (client, opts.name, guard_timestamp,
            opts.guard_loc_class, guard_risk, &info);
    int exit_rc = fact_remote_exit (client, command, rc, "tenant_show_failed");
    if (exit_rc != 0)
      return exit_rc;
    g_autofree gchar *name = g_uri_escape_string (info.tenant_id, NULL, TRUE);
    g_autofree gchar *owner = g_uri_escape_string (info.owner, NULL, TRUE);
    g_print ("tenant=%s owner=%s sealed=%s sealed_by_capacity=%s\n", name, owner,
        info.sealed ? "true" : "false", info.sealed_by_capacity != NULL ? info.sealed_by_capacity : "none");
    return 0;
  }
  if (deleting) {
    g_autofree gchar *holders = NULL;
    wyrelog_error_t result = wyl_client_tenant_delete (client, opts.name, request_id,
            guard_timestamp, opts.guard_loc_class, guard_risk, &holders);
    int exit_code = fact_remote_exit (client, command, result, "tenant_delete_failed");
    if (holders != NULL) {
      g_autofree gchar *escaped = g_uri_escape_string (holders, NULL, TRUE);
      g_printerr ("wyctl: tenant deletion blocked by holders=%s\n", escaped);
    }
    if (exit_code == 0) {
      g_autofree gchar *escaped = g_uri_escape_string (opts.name, NULL, TRUE);
      g_print ("tenant=%s deleted=true request_id=%s\n", escaped, request_id);
    } else {
      g_printerr ("wyctl: tenant delete request_id=%s; repeat the same tenant and id after an uncertain outcome\n", request_id);
    }
    return exit_code;
  }
  gboolean changed = FALSE;
  wyrelog_error_t rc;
  if (transferring)
    rc = wyl_client_tenant_transfer_owner (client, opts.name, opts.to, request_id,
            guard_timestamp, opts.guard_loc_class, guard_risk, &changed);
  else if (sealing)
    rc = wyl_client_tenant_seal (client, opts.name, request_id,
            guard_timestamp, opts.guard_loc_class, guard_risk, &changed);
  else if (g_strcmp0 (action, "create") == 0)
    rc = wyl_client_tenant_create (client, opts.name, guard_timestamp,
            opts.guard_loc_class, guard_risk, &changed);
  else
    rc = wyl_client_tenant_unseal (client, opts.name, guard_timestamp,
            opts.guard_loc_class, guard_risk, &changed);
  g_autofree gchar *fallback = g_strdup_printf ("tenant_%s_failed", action);
  int exit_rc = fact_remote_exit (client, command, rc, fallback);
  g_autofree gchar *tenant = g_uri_escape_string (opts.name, NULL, TRUE);
  if (exit_rc == 0) {
    if (sealing || transferring || deleting)
      g_print ("tenant=%s changed=%s request_id=%s\n", tenant,
          changed ? "true" : "false", request_id);
    else
      g_print ("tenant=%s changed=%s\n", tenant, changed ? "true" : "false");
    return 0;
  }
  guint status = wyl_client_get_last_http_status (client);
  g_autofree gchar *error_code = wyl_client_dup_last_error_code (client);
  /* The daemon keeps one pending repair for all tenants: after a tenant
   * change fails past its commit, every tenant change is refused until
   * that same change is repeated.  It names which case refused this one,
   * and either way this request changed nothing (#1274). */
  gboolean repair_pending = g_strcmp0 (error_code,
          "tenant_repair_pending") == 0;
  gboolean repair_running = g_strcmp0 (error_code,
          "tenant_repair_in_progress") == 0;
  gboolean pending = repair_pending || repair_running;
  gboolean unknown = wyctl_remote_outcome_unknown (client, rc);
  /* A seal's own id is the key to its repair, whatever the failure: print
   * it as a fact before any advice. */
  if (sealing)
    g_printerr ("wyctl: tenant seal request_id=%s\n", request_id);
  if (transferring)
    g_printerr ("wyctl: tenant transfer-owner request_id=%s; retry the same intent with this id\n", request_id);
  if (repair_pending)
    g_printerr ("wyctl: another tenant change failed after its commit and "
        "its repair is pending; repeat that change first (a seal with the "
        "--request-id it printed), then this one\n");
  if (repair_running)
    g_printerr ("wyctl: another request is completing this change's pending "
        "repair; repeat the same command once it finishes\n");
  if (sealing && status == 409)
    g_printerr ("wyctl: seal request_id=%s cannot apply: the tenant changed "
        "after it was recorded, or the id belongs to another request; "
        "`wyctl tenant list` shows the tenant's state; seal again without "
        "--request-id if it still needs sealing\n", request_id);
  else if (sealing && unknown && !pending)
    g_printerr ("wyctl: the seal outcome is unknown; repeat it with "
        "--request-id %s, not a new id\n", request_id);
  /* A repeated unseal is not harmless: if another operator sealed the
   * tenant in the meantime, for an incident say, it reopens it (#1274). */
  else if (!pending && unknown && g_strcmp0 (action, "unseal") == 0)
    g_printerr ("wyctl: the unseal outcome is unknown; check `wyctl tenant "
        "list` before repeating it: a repeat reopens the tenant even if "
        "another operator sealed it since\n");
  else if (!pending && unknown)
    g_printerr ("wyctl: the outcome is unknown; repeating the same tenant %s "
        "is safe\n", action);
  return exit_rc;
}

/* Print one assign-owner outcome; TRUE when the migration applied it. */
static gboolean
tenant_assign_owner_report (wyl_policy_store_t *store, const gchar *tenant,
    const gchar *owner)
{
  if (wyl_policy_store_tenant_owner_assignment_applied (store, tenant)) {
    g_print ("tenant=%s owner=%s assigned=yes\n", tenant, owner);
    return TRUE;
  }
  WylPolicyTenantAuthorityRecord *record = NULL;
  wyrelog_error_t rc =
      wyl_policy_store_read_tenant_authority (store, tenant, &record);
  if (rc == WYRELOG_E_OK)
    g_print ("tenant=%s owner=%s assigned=no reason=already_owned\n",
        tenant, record->owner_subject_id);
  else
    g_print ("tenant=%s assigned=no reason=%s\n", tenant,
        rc == WYRELOG_E_NOT_FOUND ? "unknown_tenant" : "read_failed");
  wyl_policy_tenant_authority_record_free (record);
  return FALSE;
}

/* wyctl tenant assign-owner (#1338): the offline remedy for a predecessor
 * store whose tenant-owner migration fails closed because a tenant has no
 * creator grant to infer an owner from.  Run with the daemon stopped.  It
 * opens the store (maintenance-exclusive when a KeyProvider is given), hands
 * the operator's TENANT=SUBJECT assignments to the migration, and reports
 * each one.  An assignment never changes a tenant that already has an
 * owner; such a request, or one naming an unknown tenant, is reported and
 * fails the command so nothing the operator asked for is silently dropped.
 */
static int
run_tenant_assign_owner (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  g_auto (WyctlTenantAssignOwnerOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"store", 0, 0, G_OPTION_ARG_STRING, &opts.store_path,
     "Policy store path (SQLite file)", "PATH"},
    {"keyprovider", 0, 0, G_OPTION_ARG_STRING, &opts.keyprovider_path,
     "KeyProvider spec for encrypted stores", "SPEC"},
    {"assign", 0, 0, G_OPTION_ARG_STRING_ARRAY, &opts.assignments,
     "Owner for an unowned tenant (repeatable)", "TENANT=SUBJECT"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new
        ("- assign owners to tenants a store migration cannot resolve");
  g_option_context_add_main_entries (context, entries, NULL);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected tenant assign-owner argument: %s\n",
        argv[1]);
    return 2;
  }
  g_autofree gchar *store_path = wyctl_resolve_string_option (opts.store_path,
          global_opts->settings, "default-policy-store");
  g_autofree gchar *keyprovider_path =
      wyctl_resolve_string_option (opts.keyprovider_path,
          global_opts->settings, "default-keyprovider");
  if (store_path == NULL || store_path[0] == '\0') {
    g_printerr ("wyctl: tenant assign-owner requires --store\n");
    return 2;
  }
  guint n_assignments = opts.assignments != NULL
      ? g_strv_length (opts.assignments) : 0;
  if (n_assignments == 0) {
    g_printerr ("wyctl: tenant assign-owner requires --assign\n");
    return 2;
  }
  g_autoptr (GPtrArray) tenants = g_ptr_array_new_with_free_func (g_free);
  g_autoptr (GPtrArray) owners = g_ptr_array_new_with_free_func (g_free);
  for (guint i = 0; i < n_assignments; i++) {
    const gchar *eq = strchr (opts.assignments[i], '=');
    if (eq == NULL || eq == opts.assignments[i] || eq[1] == '\0') {
      g_printerr ("wyctl: invalid --assign (expected TENANT=SUBJECT): %s\n",
          opts.assignments[i]);
      return 2;
    }
    g_ptr_array_add (tenants, g_strndup (opts.assignments[i],
        (gsize) (eq - opts.assignments[i])));
    g_ptr_array_add (owners, g_strdup (eq + 1));
  }

  wyl_policy_store_t *store = NULL;
  wyrelog_error_t rc;
  if (keyprovider_path != NULL && keyprovider_path[0] != '\0') {
    wyl_keyprovider_file_t *kp =
        wyl_keyprovider_file_new_from_spec (keyprovider_path);
    if (kp == NULL) {
      g_printerr ("wyctl: invalid --keyprovider\n");
      return 2;
    }
    wyl_policy_store_open_options_t open_opts = {
      .path = store_path,
      .keyprovider_vtable = wyl_keyprovider_file_get_vtable (),
      .keyprovider_state = kp,
      .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
      .require_encrypted = TRUE,
      .maintenance_exclusive = TRUE,
    };
    rc = wyl_policy_store_open_with_options (&open_opts, &store);
  } else {
    rc = wyl_policy_store_open (store_path, &store);
  }
  if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: open store failed: %s\n", wyrelog_error_string (rc));
    return 1;
  }
  int exit_rc = 0;
  rc = wyl_policy_store_set_tenant_owner_assignments (store,
          (const gchar * const *) tenants->pdata,
          (const gchar * const *) owners->pdata, n_assignments);
  if (rc == WYRELOG_E_INVALID) {
    g_printerr ("wyctl: invalid --assign: each tenant must be named once, "
        "must not be built in, and needs a valid human owner\n");
    exit_rc = 2;
  } else if (rc == WYRELOG_E_OK
      && (rc = wyl_policy_store_create_schema (store)) != WYRELOG_E_OK) {
    g_printerr ("wyctl: tenant owner migration failed: %s\n",
        wyrelog_error_string (rc));
    exit_rc = 1;
  } else if (rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: tenant assign-owner failed: %s\n",
        wyrelog_error_string (rc));
    exit_rc = 1;
  }
  if (exit_rc == 0) {
    for (guint i = 0; i < n_assignments; i++)
      if (!tenant_assign_owner_report (store, tenants->pdata[i],
          owners->pdata[i]))
        exit_rc = 1;
  }
  /* One exit: the close is where an encrypted store publishes, so its
   * result is part of the outcome. */
  wyrelog_error_t close_rc = wyl_policy_store_try_close (&store);
  if (store != NULL)
    wyl_policy_store_close (store);
  if (close_rc != WYRELOG_E_OK) {
    g_printerr ("wyctl: persisting the store failed: %s\n",
        wyrelog_error_string (close_rc));
    if (exit_rc == 0)
      exit_rc = 1;
  }
  return exit_rc;
}

static int
run_user_command (const WyctlOptions *global_opts, gint argc, gchar **argv,
    const gchar *action)
{
  g_auto (WyctlUserOptions) opts = {0};
  gboolean list = g_strcmp0 (action, "list") == 0;
  gboolean deleting = g_strcmp0 (action, "delete") == 0;
  GOptionEntry entries[] = {
    {"subject",0,0,G_OPTION_ARG_STRING,&opts.subject,"Human subject","SUBJECT"},
    {"tenant",0,0,G_OPTION_ARG_STRING,&opts.tenant,"Only __wr_default is accepted","TENANT"},
    {"request-id",0,0,G_OPTION_ARG_STRING,&opts.request_id,"Operation request id to repeat","ID"},
    {"access-token-file",0,0,G_OPTION_ARG_STRING,&opts.access_token_file,"MFA-assured SYSTEM admin access token","PATH"},
    {"guard-timestamp",0,0,G_OPTION_ARG_STRING,&opts.guard_timestamp_arg,"Guard timestamp","US"},
    {"guard-loc-class",0,0,G_OPTION_ARG_STRING,&opts.guard_loc_class,"Guard location class","CLASS"},
    {"guard-risk",0,0,G_OPTION_ARG_STRING,&opts.guard_risk_arg,"Guard risk score","N"},
    {"yes",0,0,G_OPTION_ARG_NONE,&opts.yes,"Confirm permanent user and owned tenant deletion",NULL},
    {NULL}
  };
  g_autofree gchar *description = g_strdup_printf ("- user %s", action);
  g_autoptr (GOptionContext) context = g_option_context_new (description);
  g_option_context_add_main_entries (context, entries, NULL);
  g_autoptr (GError) error = NULL;
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n",error->message); return 2;
  }
  if (argc > 1 || (opts.tenant != NULL && g_strcmp0 (opts.tenant, WYL_TENANT_DEFAULT))
      || (list && (opts.subject != NULL || opts.request_id != NULL)) || (!deleting && opts.yes)
      || (!list && !wyl_policy_human_subject_is_valid (opts.subject))) {
    g_printerr ("wyctl: invalid user options; use a valid --subject and system-wide context\n"); return 2;
  }
  gchar minted[WYL_REQUEST_ID_STRING_BUF] = "";
  const gchar *request = opts.request_id;
  if (!list) {
    if (request == NULL) {
      if (wyl_request_id_new (minted,sizeof minted) != WYRELOG_E_OK) return 1;
      request = minted;
    } else if (!wyl_request_id_is_canonical (request)) {
      g_printerr ("wyctl: invalid --request-id\n"); return 2;
    }
  }
  gint64 timestamp = 0, risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg,opts.guard_loc_class,opts.guard_risk_arg,&timestamp,&risk)) return 2;
  g_autoptr (WylClient) client = NULL;
  int exit_code = create_tenant_client (global_opts,opts.access_token_file,&client);
  if (exit_code != 0) return exit_code;
  g_autofree gchar *command = g_strdup_printf ("user %s",action);
  wyrelog_error_t rc;
  if (list) {
    g_auto (WylClientUserList) users = {0};
    rc = wyl_client_user_list (client,timestamp,opts.guard_loc_class,risk,&users);
    exit_code = fact_remote_exit (client,command,rc,"user_list_failed");
    if (exit_code != 0) return exit_code;
    for (gsize i=0; i<users.len; i++)g_print ("subject=%s state=%s\n",users.items[i].subject,users.items[i].state);
    return 0;
  }
  g_printerr ("wyctl: user %s request_id=%s\n",action,request);
  if (deleting) {
    g_auto (WylClientUserDeletePreview) preview = {0};
    rc = wyl_client_user_delete_preview (client,opts.subject,request,timestamp,opts.guard_loc_class,risk,&preview);
    exit_code = fact_remote_exit (client,command,rc,"user_preview_failed");
    if (exit_code != 0) return exit_code;
    g_autofree gchar *tenants = g_strjoinv (",",preview.tenants);
    g_printerr ("wyctl: delete subject=%s tenants=%s permissions=%" G_GUINT64_FORMAT " data_bytes_estimate=%" G_GUINT64_FORMAT " fingerprint=%s\n",
        opts.subject,tenants,preview.permission_count,preview.data_bytes,preview.fingerprint);
    if (preview.unsealed[0] || preview.blockers[0]) {
      g_printerr ("wyctl: deletion blocked unsealed=%s holders=%s\n",preview.unsealed,preview.blockers); return 1;
    }
    if (!opts.yes) {
#ifdef G_OS_WIN32
      gboolean tty = _isatty (_fileno (stdin)) != 0;
#else
      gboolean tty = isatty (STDIN_FILENO) != 0;
#endif
      if (!tty) {
        g_printerr ("wyctl: user delete requires --yes in noninteractive use\n"); return 2;
      }
      gchar answer[32] = {0};
      g_printerr ("Permanently delete this user and listed data? Type delete: ");
      if (fgets (answer,sizeof answer,stdin) == NULL || g_strcmp0 (g_strstrip (answer),"delete")) {
        g_printerr ("wyctl: deletion cancelled\n"); return 2;
      }
    }
    rc = wyl_client_user_delete (client,opts.subject,request,preview.fingerprint,timestamp,opts.guard_loc_class,risk);
  } else if (g_str_equal (action,"create")) rc = wyl_client_user_create (client,opts.subject,request,timestamp,opts.guard_loc_class,risk);
  else rc = wyl_client_user_disable (client,opts.subject,request,timestamp,opts.guard_loc_class,risk);
  exit_code = fact_remote_exit (client,command,rc,"user_mutation_failed");
  if (exit_code == 0) g_print ("subject=%s action=%s request_id=%s\n",opts.subject,action,request);
  return exit_code;
}

static int
run_user (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing user command (create|list|disable|delete)\n"); return 2;
  }
  if (g_strcmp0 (argv[1], "create") == 0)
    return run_user_command (global_opts, argc - 1, argv + 1, "create");
  if (g_strcmp0 (argv[1], "list") == 0)
    return run_user_command (global_opts, argc - 1, argv + 1, "list");
  if (g_strcmp0 (argv[1], "disable") == 0)
    return run_user_command (global_opts, argc - 1, argv + 1, "disable");
  if (g_strcmp0 (argv[1], "delete") == 0)
    return run_user_command (global_opts, argc - 1, argv + 1, "delete");
  g_printerr ("wyctl: unknown user command: %s\n", argv[1]);
  return 2;
}

/* Owner-issued data credentials (#1477).  The secret of an issue or rotate
 * goes only to a new 0600 file, never to stdout, stderr or argv. */
#define WYCTL_DATA_CREDENTIAL_MAX_SECONDS (G_MAXINT64 / G_USEC_PER_SEC)

/* --expires-in: a whole, positive number of seconds, minutes, hours or days,
 * such as "90d", matching ^[1-9][0-9]*[smhd]$ and no longer than the client
 * accepts.  The daemon enforces its own maximum. */
static gboolean
parse_data_credential_lifetime (const gchar *raw, gint64 *out_seconds)
{
  static const struct
  {
    gchar unit;
    gint64 seconds;
  } units[] = {
    {'s', 1}, {'m', 60}, {'h', 60 * 60}, {'d', 24 * 60 * 60},
  };
  gsize len = raw != NULL ? strlen (raw) : 0;
  if (len < 2 || raw[0] < '1' || raw[0] > '9')
    return FALSE;
  gint64 unit = 0;
  for (gsize i = 0; i < G_N_ELEMENTS (units); i++)
    if (raw[len - 1] == units[i].unit)
      unit = units[i].seconds;
  if (unit == 0)
    return FALSE;
  gint64 count = 0;
  for (gsize i = 0; i + 1 < len; i++) {
    if (raw[i] < '0' || raw[i] > '9')
      return FALSE;
    gint64 digit = raw[i] - '0';
    if (count > (WYCTL_DATA_CREDENTIAL_MAX_SECONDS - digit) / 10)
      return FALSE;
    count = count * 10 + digit;
  }
  if (count > WYCTL_DATA_CREDENTIAL_MAX_SECONDS / unit)
    return FALSE;
  *out_seconds = count * unit;
  return TRUE;
}

/* NAMES %-escaped and joined by commas, "*" for ALL and "-" for none. */
static gchar *
data_credential_join_escaped (gchar *const *names, gboolean all)
{
  if (all)
    return g_strdup ("*");
  if (names == NULL || names[0] == NULL)
    return g_strdup ("-");
  g_autoptr (GString) joined = g_string_new (NULL);
  for (gsize i = 0; names[i] != NULL; i++) {
    g_autofree gchar *escaped = g_uri_escape_string (names[i], NULL, TRUE);
    if (i > 0)
      g_string_append_c (joined, ',');
    g_string_append (joined, escaped);
  }
  return g_string_free (g_steal_pointer (&joined), FALSE);
}

static gchar *
data_credential_escape_or_dash (const gchar *value)
{
  return value != NULL ? g_uri_escape_string (value, NULL, TRUE)
         : g_strdup ("-");
}

static gchar *
data_credential_time_or_dash (gint64 value_us)
{
  return value_us > 0 ? g_strdup_printf ("%" G_GINT64_FORMAT, value_us)
         : g_strdup ("-");
}

static void
print_data_credential_row (const WylClientDataCredential *credential)
{
  g_autofree gchar *id = data_credential_escape_or_dash
        (credential->credential_id);
  g_autofree gchar *state = data_credential_escape_or_dash (credential->state);
  g_autofree gchar *operations = data_credential_join_escaped
        (credential->operations, FALSE);
  g_autofree gchar *graphs = data_credential_join_escaped (credential->graphs,
          credential->all_graphs);
  g_autofree gchar *issuer = data_credential_escape_or_dash
        (credential->issuer);
  g_autofree gchar *last_used = data_credential_time_or_dash
        (credential->last_used_at_us);
  g_autofree gchar *revoked_at = data_credential_time_or_dash
        (credential->revoked_at_us);
  g_autofree gchar *revoked_by = data_credential_escape_or_dash
        (credential->revoked_by);
  g_autofree gchar *revoked_reason = data_credential_escape_or_dash
        (credential->revoked_reason);
  g_autofree gchar *rotated_from = data_credential_escape_or_dash
        (credential->rotated_from);
  g_print ("credential_id=%s state=%s operations=%s graphs=%s issuer=%s "
      "generation=%" G_GUINT64_FORMAT " created_at_us=%" G_GINT64_FORMAT
      " expires_at_us=%" G_GINT64_FORMAT " last_used_at_us=%s "
      "revoked_at_us=%s revoked_by=%s revoked_reason=%s rotated_from=%s\n",
      id, state, operations, graphs, issuer, credential->generation,
      credential->created_at_us, credential->expires_at_us, last_used,
      revoked_at, revoked_by, revoked_reason, rotated_from);
}

/* Writes the exchange document {"credential_id":"…","credential_secret":"…"}
 * and a newline to PATH, a new file of mode 0600 (see
 * wyctl_token_file_write_protected).  The document is assembled by copying
 * into one fixed allocation, never a growing string or a formatter, and is
 * wiped on every path.  The client accepted the id as canonical and the
 * secret as 43 base64url characters, so neither needs JSON escaping. */
static WyctlTokenFileStatus
data_credential_write_secret (const gchar *path,
    const WylClientDataCredentialSecretResult *result)
{
  static const gchar head[] = "{\"credential_id\":\"";
  static const gchar middle[] = "\",\"credential_secret\":\"";
  static const gchar tail[] = "\"}\n";
  const gchar *id = result->credential.credential_id;
  if (id == NULL || result->secret.text == NULL || result->secret.len == 0)
    return WYCTL_TOKEN_FILE_INVALID_BYTES;
  gsize id_len = strlen (id);
  gsize len = sizeof head - 1 + id_len + sizeof middle - 1
      + result->secret.len + sizeof tail - 1;
  gchar *document = g_malloc (len);
  gsize at = 0;
  memcpy (document + at, head, sizeof head - 1);
  at += sizeof head - 1;
  memcpy (document + at, id, id_len);
  at += id_len;
  memcpy (document + at, middle, sizeof middle - 1);
  at += sizeof middle - 1;
  memcpy (document + at, result->secret.text, result->secret.len);
  at += result->secret.len;
  memcpy (document + at, tail, sizeof tail - 1);
  WyctlTokenFileStatus status = wyctl_token_file_write_protected (path,
          document, len);
  sodium_memzero (document, len);
  g_free (document);
  return status;
}

static const gchar *
data_credential_write_reason (WyctlTokenFileStatus status)
{
  switch (status) {
    case WYCTL_TOKEN_FILE_ALREADY_EXISTS:
      return "it already exists";
    case WYCTL_TOKEN_FILE_UNSAFE_PARENT:
    case WYCTL_TOKEN_FILE_SYMLINK:
      return "unsafe parent directory or symlink";
    case WYCTL_TOKEN_FILE_PERMISSION_DENIED:
    case WYCTL_TOKEN_FILE_PERMISSIONS_TOO_BROAD:
      return "permission denied";
    case WYCTL_TOKEN_FILE_INVALID_BYTES:
      return "the answer carried no secret";
    default:
      return "I/O error";
  }
}

/* Whether a failed issue or rotate answer proves that the request created
 * nothing.  tenant_data_credential_mutation_handler (wyrelog/daemon/http.c)
 * parses the body, authenticates the actor, takes the policy write, and
 * checks the seal and the issuer's operations, all before it runs the
 * publication that commits a credential.  These answers come only from
 * those steps:
 *   - every 401: only the guard step (authorize_guarded_session_action_
 *     extended and set_auth_failure_error) answers 401; no later step of
 *     the handler does;
 *   - 400 data_credential_expiry_required and data_credential_expiry_invalid:
 *     only data_credential_parse_body;
 *   - 400 invalid_tenant_request and 403 tenant_builtin_immutable:
 *     data_credential_actor_authenticate, before the guard step;
 *   - 400 invalid_tenant_auth, 403 tenant_denied and 403 tenant_mfa_required:
 *     the guard step and tenant_actor_authenticate;
 *   - 403 data_credential_operation_denied and 409 tenant_sealed: the
 *     handler's own refusal, set before the publication, which then never
 *     runs (a sealed tenant can also be refused by the guard step).
 * Every other answer, data_credential_denied, invalid_data_credential_request
 * and data_credential_unavailable among them, can also come from the store or
 * follow a commit, as can an answer whose code the client did not keep. */
static gboolean
data_credential_answer_is_pre_commit (WylClient *client)
{
  static const struct
  {
    guint status;
    const gchar *code;
  } definite[] = {
    {400, "data_credential_expiry_required"},
    {400, "data_credential_expiry_invalid"},
    {400, "invalid_tenant_request"},
    {400, "invalid_tenant_auth"},
    {403, "tenant_builtin_immutable"},
    {403, "tenant_denied"},
    {403, "tenant_mfa_required"},
    {403, "data_credential_operation_denied"},
    {409, "tenant_sealed"},
  };
  guint status = wyl_client_get_last_http_status (client);
  if (status == 401)
    return TRUE;
  g_autofree gchar *code = wyl_client_dup_last_error_code (client);
  for (gsize i = 0; code != NULL && i < G_N_ELEMENTS (definite); i++)
    if (status == definite[i].status && g_str_equal (code, definite[i].code))
      return TRUE;
  return FALSE;
}

/* Report a failed data-credential request and return its exit status: the
 * fact_remote_exit convention, except that a refusal made before sending is
 * 2 and a complete success answer that could not be used is 5, since an
 * issue or rotate may have committed behind it. */
static int
data_credential_exit (WylClient *client, const gchar *action,
    wyrelog_error_t rc, const gchar *refused)
{
  guint status = wyl_client_get_last_http_status (client);
  if (rc == WYRELOG_E_INVALID && status == 0) {
    g_printerr ("wyctl: tenant data-credential %s refused before sending: "
        "%s\n", action, refused);
    return 2;
  }
  g_autofree gchar *command = g_strdup_printf ("tenant data-credential %s",
          action);
  if (rc == WYRELOG_E_IO && status >= 200 && status < 300
      && wyl_client_last_response_is_complete (client)) {
    g_printerr ("wyctl: %s failed: invalid daemon response\n", command);
    return 5;
  }
  g_autofree gchar *fallback = g_strdup_printf
        ("tenant_data_credential_%s_failed", action);
  return fact_remote_exit (client, command, rc, fallback);
}

/* Settle an issue or rotate.  On success the secret is written, then wiped
 * with the result by the caller's cleanup. */
static int
data_credential_finish_secret (WylClient *client, const gchar *action,
    wyrelog_error_t rc, WylClientDataCredentialSecretResult *result,
    const gchar *tenant, const gchar *old_id, const gchar *request_id,
    gboolean minted, const gchar *output)
{
  g_autofree gchar *command = g_strdup_printf ("tenant data-credential %s",
          action);
  gboolean rotating = old_id != NULL;
  if (rc == WYRELOG_E_CONFLICT && result->replayed) {
    g_printerr ("wyctl: %s request_id=%s was already applied: credential %s "
        "exists and its secret cannot be shown again\n", command, request_id,
        result->credential.credential_id);
    g_printerr ("wyctl: if that secret is lost, revoke the credential with "
        "`wyctl tenant data-credential revoke --tenant %s --id %s`\n", tenant,
        result->credential.credential_id);
    return 4;
  }
  if (rc != WYRELOG_E_OK) {
    int exit_rc = data_credential_exit (client, action, rc, rotating
            ? "check --tenant and --id, and that the daemon URL is a literal "
            "loopback address"
            : "check --tenant, --ops and --graph, and that the daemon URL is "
            "a literal loopback address");
    if (exit_rc == 2)
      return exit_rc;
    wyctl_print_service_request_id (client, rc, command, request_id);
    /* A minted id is new, so a pre-commit answer settles it; a repeated id
     * may name a credential an earlier attempt created. */
    if (!minted || !data_credential_answer_is_pre_commit (client))
      g_printerr ("wyctl: the credential may have been created; re-run the "
          "same command with `--request-id %s` to find out (a created "
          "credential comes back as a replay)\n", request_id);
    return exit_rc;
  }

  const WylClientDataCredential *credential = &result->credential;
  WyctlTokenFileStatus status = data_credential_write_secret (output, result);
  if (status != WYCTL_TOKEN_FILE_OK
      && status != WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN) {
    /* An incomplete copy is not "gone": part or all of the secret sits in a
     * file that could not be removed, so it gets its own first line. The
     * credential still needs the same revoke or rotate. */
    if (status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS && rotating)
      g_printerr ("wyctl: credential %s replaced %s, which is now revoked, "
          "but writing its secret to %s failed and an incomplete copy could "
          "not be removed; delete it, do not use it\n",
          credential->credential_id, old_id, output);
    else if (status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS)
      g_printerr ("wyctl: credential %s was issued, but writing its secret "
          "to %s failed and an incomplete copy could not be removed; delete "
          "it, do not use it\n", credential->credential_id, output);
    else if (rotating)
      g_printerr ("wyctl: credential %s replaced %s, which is now revoked, "
          "but its secret could not be written to %s: %s; the secret is "
          "gone\n", credential->credential_id, old_id, output,
          data_credential_write_reason (status));
    else
      g_printerr ("wyctl: credential %s was issued, but its secret could not "
          "be written to %s: %s; the secret is gone\n",
          credential->credential_id, output,
          data_credential_write_reason (status));
    if (rotating)
      g_printerr ("wyctl: rotate it again with `wyctl tenant data-credential "
          "rotate --tenant %s --id %s --output <fresh path>`\n", tenant,
          credential->credential_id);
    else
      g_printerr ("wyctl: revoke it with `wyctl tenant data-credential revoke "
          "--tenant %s --id %s`, then issue a new one\n", tenant,
          credential->credential_id);
    return 1;
  }

  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *id = data_credential_escape_or_dash
        (credential->credential_id);
  g_autofree gchar *state = data_credential_escape_or_dash (credential->state);
  if (rotating) {
    g_autofree gchar *rotated_from = data_credential_escape_or_dash
          (credential->rotated_from);
    g_print ("tenant=%s credential_id=%s rotated_from=%s generation=%"
        G_GUINT64_FORMAT " state=%s expires_at_us=%" G_GINT64_FORMAT
        " request_id=%s\n", escaped_tenant, id, rotated_from,
        credential->generation, state, credential->expires_at_us,
        request_id);
  } else {
    g_autofree gchar *operations = data_credential_join_escaped
          (credential->operations, FALSE);
    g_autofree gchar *graphs = data_credential_join_escaped
          (credential->graphs, credential->all_graphs);
    g_print ("tenant=%s credential_id=%s state=%s operations=%s graphs=%s "
        "expires_at_us=%" G_GINT64_FORMAT " request_id=%s\n", escaped_tenant,
        id, state, operations, graphs, credential->expires_at_us, request_id);
  }
  /* The file exists, but the directory entry may not survive a crash. */
  if (status == WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN) {
    g_printerr ("wyctl: secret written to %s (mode 0600), but flushing its "
        "directory failed, so the file may not survive a crash; inspect it "
        "before acting on it\n", output);
    return 1;
  }
  g_printerr ("wyctl: secret written to %s (mode 0600); it is not shown "
      "again\n", output);
  return 0;
}

static const gchar *const data_credential_exit_codes =
    "Data credentials are managed by the tenant's owner through the\n"
    "__wr_default session with MFA; a SYSTEM administrator may also list\n"
    "and revoke them.\n"
    "\n"
    "Exit codes:\n"
    "  0: the request succeeded.\n"
    "  1: issue or rotate succeeded at the daemon, but the secret file could\n"
    "     not be written, or its directory could not be flushed.\n"
    "  2: local arguments, the output file, credentials or proxy settings\n"
    "     are invalid; nothing was sent.\n"
    "  3: the daemon rejected the request as invalid.\n"
    "  4: the daemon denied the request by policy, it conflicts with the\n"
    "     tenant's state, or it repeated an applied request id (a replay).\n"
    "  5: not found, busy, transport, internal or unreadable-response\n"
    "     failure.\n"
    "  6: authentication failed or is required.";

static int
run_tenant_data_credential_command (const WyctlOptions *global_opts,
    gint argc, gchar **argv, const gchar *action)
{
  g_auto (WyctlTenantDataCredentialOptions) opts = { 0 };
  gboolean issuing = g_strcmp0 (action, "issue") == 0;
  gboolean rotating = g_strcmp0 (action, "rotate") == 0;
  gboolean revoking = g_strcmp0 (action, "revoke") == 0;
  gboolean secret = issuing || rotating;
  GOptionEntry issue_entries[] = {
    {"ops", 0, 0, G_OPTION_ARG_STRING, &opts.ops,
     "Operations to grant, comma-separated: query, infer, insert, delete, "
     "update", "OPS"},
    {"graph", 0, 0, G_OPTION_ARG_STRING_ARRAY, &opts.graphs,
     "Graph to grant (repeat for up to 64)", "GRAPH"},
    {"all-graphs", 0, 0, G_OPTION_ARG_NONE, &opts.all_graphs,
     "Grant every graph of the tenant, present and future", NULL},
    {"expires-in", 0, 0, G_OPTION_ARG_STRING, &opts.expires_in_arg,
     "Lifetime: a whole number of s, m, h or d, such as 90d", "DURATION"},
    {NULL}
  };
  GOptionEntry id_entries[] = {
    {"id", 0, 0, G_OPTION_ARG_STRING, &opts.credential_id,
     "Data credential id", "ID"},
    {NULL}
  };
  GOptionEntry secret_entries[] = {
    {"output", 0, 0, G_OPTION_ARG_STRING, &opts.output,
     "New file for the secret, created with mode 0600", "PATH"},
    {"request-id", 0, 0, G_OPTION_ARG_STRING, &opts.request_id,
     "Request id of an earlier attempt to repeat", "ID"},
    {NULL}
  };
  GOptionEntry entries[] = {
    {"tenant", 0, 0, G_OPTION_ARG_STRING, &opts.tenant, "Tenant", "TENANT"},
    {"access-token-file", 0, 0, G_OPTION_ARG_STRING, &opts.access_token_file,
     "Bearer access token file", "PATH"},
    {"guard-timestamp", 0, 0, G_OPTION_ARG_STRING,
     &opts.guard_timestamp_arg, "Guard timestamp", "US"},
    {"guard-loc-class", 0, 0, G_OPTION_ARG_STRING, &opts.guard_loc_class,
     "Guard location class", "CLASS"},
    {"guard-risk", 0, 0, G_OPTION_ARG_STRING, &opts.guard_risk_arg,
     "Guard risk score", "N"},
    {NULL}
  };
  const gchar *about = issuing
      ? "Issues a data credential and writes its secret, once, to a new\n"
      "file of mode 0600 named by --output.  --expires-in is required.\n"
      "Name each graph with --graph, or grant every graph with --all-graphs;\n"
      "one of the two is required.  When the outcome is unknown, repeat the\n"
      "command with the printed --request-id: a credential it created comes\n"
      "back as a replay, whose secret cannot be shown again.\n\n"
      : rotating
      ? "Replaces a credential with a new one of the same scope and expiry,\n"
      "revokes the old one, and writes the new secret to a new file of\n"
      "mode 0600 named by --output.  Repeat an unknown outcome with the\n"
      "printed --request-id.\n\n"
      : revoking
      ? "Revokes a credential at once.  Repeating a revoke is safe.\n\n"
      : "Lists the tenant's data credentials; secrets are never shown.\n\n";
  g_autofree gchar *summary = g_strdup_printf ("- tenant data-credential %s",
          action);
  g_autofree gchar *description = g_strconcat (about,
          data_credential_exit_codes, NULL);
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context = g_option_context_new (summary);
  if (issuing)
    g_option_context_add_main_entries (context, issue_entries, NULL);
  if (rotating || revoking)
    g_option_context_add_main_entries (context, id_entries, NULL);
  if (secret)
    g_option_context_add_main_entries (context, secret_entries, NULL);
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context, description);
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected tenant data-credential %s argument: %s\n",
        action, argv[1]);
    return 2;
  }
  /* The target tenant is always named: never the configured default. */
  if (opts.tenant == NULL || opts.tenant[0] == '\0') {
    g_printerr ("wyctl: missing --tenant\n");
    return 2;
  }
  gint64 expires_in_seconds = 0;
  if (issuing) {
    gboolean named = opts.graphs != NULL && opts.graphs[0] != NULL;
    if (opts.ops == NULL || opts.ops[0] == '\0') {
      g_printerr ("wyctl: missing --ops\n");
      return 2;
    }
    if (named && opts.all_graphs) {
      g_printerr ("wyctl: pass --graph or --all-graphs, not both\n");
      return 2;
    }
    if (!named && !opts.all_graphs) {
      g_printerr ("wyctl: tenant data-credential issue needs --graph G "
          "(repeatable) or --all-graphs\n");
      return 2;
    }
    if (opts.expires_in_arg == NULL) {
      g_printerr ("wyctl: missing --expires-in; a data credential always "
          "expires\n");
      return 2;
    }
    if (!parse_data_credential_lifetime (opts.expires_in_arg,
        &expires_in_seconds)) {
      g_printerr ("wyctl: invalid --expires-in: use a whole number of s, m, "
          "h or d, such as 90d\n");
      return 2;
    }
  }
  if ((rotating || revoking)
      && (opts.credential_id == NULL || opts.credential_id[0] == '\0')) {
    g_printerr ("wyctl: missing --id\n");
    return 2;
  }
  if (secret && (opts.output == NULL || opts.output[0] == '\0')) {
    g_printerr ("wyctl: missing --output\n");
    return 2;
  }
  gchar minted[WYL_REQUEST_ID_STRING_BUF] = "";
  const gchar *request_id = NULL;
  if (secret && opts.request_id != NULL) {
    if (!wyl_request_id_is_canonical (opts.request_id)) {
      g_printerr ("wyctl: invalid --request-id\n");
      return 2;
    }
    request_id = opts.request_id;
  } else if (secret) {
    if (wyl_request_id_new (minted, sizeof minted) != WYRELOG_E_OK) {
      g_printerr ("wyctl: unable to mint a request id\n");
      return 2;
    }
    request_id = minted;
  }
  gint64 guard_timestamp = 0;
  gint64 guard_risk = 0;
  if (!parse_guard_options (opts.guard_timestamp_arg, opts.guard_loc_class,
      opts.guard_risk_arg, &guard_timestamp, &guard_risk))
    return 2;
  /* Refuse an existing or unsafe destination before anything is sent; the
   * protected writer still creates it exclusively afterwards. */
  g_autofree gchar *output = secret
      ? g_canonicalize_filename (opts.output, NULL) : NULL;
  if (secret && check_login_token_output ("output", output) != 0)
    return 2;
  g_autoptr (WylClient) client = NULL;
  int client_rc = create_tenant_client (global_opts, opts.access_token_file,
          &client);
  if (client_rc != 0)
    return client_rc;

  if (secret) {
    g_auto (WylClientDataCredentialSecretResult) result = { 0 };
    wyrelog_error_t rc;
    if (issuing) {
      const WylClientDataCredentialIssueRequest request = {
        .tenant = opts.tenant,
        .request_id = request_id,
        .operations = opts.ops,
        .graphs = (const gchar * const *) opts.graphs,
        .all_graphs = opts.all_graphs,
        .expires_in_seconds = expires_in_seconds,
      };
      rc = wyl_client_tenant_data_credential_issue (client, &request,
              guard_timestamp, opts.guard_loc_class, guard_risk, &result);
    } else {
      rc = wyl_client_tenant_data_credential_rotate (client, opts.tenant,
              opts.credential_id, request_id, guard_timestamp,
              opts.guard_loc_class, guard_risk, &result);
    }
    return data_credential_finish_secret (client, action, rc, &result,
               opts.tenant, rotating ? opts.credential_id : NULL, request_id,
               request_id == minted, output);
  }

  g_autofree gchar *tenant = g_uri_escape_string (opts.tenant, NULL, TRUE);
  if (revoking) {
    gboolean changed = FALSE;
    wyrelog_error_t rc = wyl_client_tenant_data_credential_revoke (client,
            opts.tenant, opts.credential_id, guard_timestamp,
            opts.guard_loc_class, guard_risk, &changed);
    if (rc != WYRELOG_E_OK) {
      int exit_rc = data_credential_exit (client, action, rc,
              "check --tenant and --id");
      if (exit_rc != 2 && wyctl_remote_outcome_unknown (client, rc))
        g_printerr ("wyctl: the revoke outcome is unknown; repeating the "
            "same revoke is safe\n");
      return exit_rc;
    }
    g_autofree gchar *id = g_uri_escape_string (opts.credential_id, NULL,
            TRUE);
    g_print ("tenant=%s credential_id=%s state=revoked changed=%s\n", tenant,
        id, changed ? "true" : "false");
    return 0;
  }

  g_auto (WylClientDataCredentialList) list = { 0 };
  wyrelog_error_t rc = wyl_client_tenant_data_credential_list (client,
          opts.tenant, guard_timestamp, opts.guard_loc_class, guard_risk,
          &list);
  if (rc != WYRELOG_E_OK)
    return data_credential_exit (client, action, rc, "check --tenant");
  for (gsize i = 0; i < list.len; i++)
    print_data_credential_row (&list.items[i]);
  return 0;
}

static int
run_tenant_data_credential (const WyctlOptions *global_opts, gint argc,
    gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing tenant data-credential command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "issue") == 0)
    return run_tenant_data_credential_command (global_opts, argc - 1,
               argv + 1, "issue");
  if (g_strcmp0 (argv[1], "list") == 0)
    return run_tenant_data_credential_command (global_opts, argc - 1,
               argv + 1, "list");
  if (g_strcmp0 (argv[1], "rotate") == 0)
    return run_tenant_data_credential_command (global_opts, argc - 1,
               argv + 1, "rotate");
  if (g_strcmp0 (argv[1], "revoke") == 0)
    return run_tenant_data_credential_command (global_opts, argc - 1,
               argv + 1, "revoke");
  g_printerr ("wyctl: unknown tenant data-credential command: %s\n",
      argv[1]);
  return 2;
}

static int
run_tenant (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing tenant command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "delete") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "delete");
  if (g_strcmp0 (argv[1], "show") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "show");
  if (g_strcmp0 (argv[1], "transfer-owner") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "transfer-owner");
  if (g_strcmp0 (argv[1], "list") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "list");
  if (g_strcmp0 (argv[1], "create") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "create");
  if (g_strcmp0 (argv[1], "seal") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "seal");
  if (g_strcmp0 (argv[1], "unseal") == 0)
    return run_tenant_command (global_opts, argc - 1, argv + 1, "unseal");
  if (g_strcmp0 (argv[1], "assign-owner") == 0)
    return run_tenant_assign_owner (global_opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "data-credential") == 0)
    return run_tenant_data_credential (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown tenant command: %s\n", argv[1]);
  return 2;
}

/* Report GET /profile/status, which needs no credential: which profile the
 * daemon runs and where it forwards events. */
static int
run_profile_status (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  g_auto (WyctlOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"daemon-url", 0, 0, G_OPTION_ARG_STRING, &opts.daemon_url,
     "Daemon URL", "URL"},
    {"timeout-ms", 0, 0, G_OPTION_ARG_STRING, &opts.timeout_ms_arg,
     "Daemon probe timeout in milliseconds", "N"},
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("- report the daemon's profile");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_description (context,
      "Prints \"profile=<system|service> system_url=<url|none>\n"
      "event_spool_dir=<path|none> event_queue_limit=<n>\".\n"
      "\n"
      "Exit codes:\n"
      "  0: the daemon reported its profile.\n"
      "  1: the daemon is unavailable or answered with an error.\n"
      "  2: local arguments are invalid.\n"
      "  3: the daemon's answer was invalid.");
  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }
  if (argc > 1) {
    g_printerr ("wyctl: unexpected profile status argument: %s\n", argv[1]);
    return 2;
  }
  const gchar *daemon_url_arg = opts.daemon_url != NULL ? opts.daemon_url :
      global_opts->daemon_url;
  const gchar *timeout_ms_arg_input = opts.timeout_ms_arg != NULL ?
      opts.timeout_ms_arg : global_opts->timeout_ms_arg;
  g_autofree gchar *daemon_url = wyctl_resolve_string_option (daemon_url_arg,
          global_opts->settings, "daemon-url");
  g_autofree gchar *timeout_ms_arg =
      wyctl_resolve_uint_option_as_string (timeout_ms_arg_input,
          global_opts->settings, "default-timeout-ms");
  if (daemon_url == NULL || daemon_url[0] == '\0') {
    g_printerr ("wyctl: missing daemon URL\n");
    return 2;
  }
  if (!daemon_url_is_valid (daemon_url)) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  guint timeout_ms = 0;
  if (!parse_timeout_ms (timeout_ms_arg, &timeout_ms)) {
    g_printerr ("wyctl: invalid timeout\n");
    return 2;
  }
  g_autofree gchar *uri = build_daemon_path_uri (daemon_url,
          "/profile/status");
  guint status = 0;
  g_autofree gchar *body = NULL;
  g_autofree gchar *data_transport = NULL;
  int probe_rc = send_status_probe (global_opts, uri, timeout_ms, &status, &body, &data_transport);
  if (probe_rc == 2) {
    g_printerr ("wyctl: invalid daemon URL\n");
    return 2;
  }
  if (probe_rc != 0) {
    g_printerr ("wyctl: daemon unavailable: %s\n", daemon_url);
    return 1;
  }
  if (status < 200 || status >= 300) {
    g_autofree gchar *code = body != NULL
        ? wyl_client_parse_remote_error_code (body, strlen (body)) : NULL;
    g_printerr ("wyctl: profile status failed: %s\n",
        code != NULL ? code : "profile_status_failed");
    return 1;
  }
  WylClientProfileStatus profile = { 0 };
  if (body == NULL || wyl_client_profile_status_decode (body, strlen (body),
      &profile) != WYRELOG_E_OK) {
    g_printerr ("wyctl: profile status failed: invalid daemon response\n");
    return 3;
  }
  g_autofree gchar *system_url = profile.system_url != NULL
      ? g_uri_escape_string (profile.system_url, ":/", TRUE) : NULL;
  g_autofree gchar *spool = profile.event_spool_dir != NULL
      ? g_uri_escape_string (profile.event_spool_dir, "/", TRUE) : NULL;
  g_print ("profile=%s system_url=%s event_spool_dir=%s event_queue_limit=%u",
      profile.profile, system_url != NULL ? system_url : "none",
      spool != NULL ? spool : "none", (guint) profile.event_queue_limit);
  if (data_transport != NULL)
    g_print (" remote_data_transport=%s", data_transport);
  g_print ("\n");
  wyl_client_profile_status_clear (&profile);
  return 0;
}

static int
run_profile (const WyctlOptions *global_opts, gint argc, gchar **argv)
{
  if (argc < 2) {
    g_printerr ("wyctl: missing profile command\n");
    return 2;
  }
  if (g_strcmp0 (argv[1], "status") == 0)
    return run_profile_status (global_opts, argc - 1, argv + 1);
  g_printerr ("wyctl: unknown profile command: %s\n", argv[1]);
  return 2;
}

#if defined (WYL_ENABLE_FAULT_INJECTION) && !defined (G_OS_WIN32)
/* #1546 test-only token-file write fault injection. This callback and its
 * hidden option exist only in enable_fault_injection builds; a release wyctl
 * has neither. It arms the named single-shot fault points and warns loudly. */
static gboolean
wyctl_fault_inject_token_file_cb (const gchar *option_name,
    const gchar *value, gpointer data, GError **error)
{
  (void) option_name;
  (void) data;
  guint mask = 0;
  if (!wyctl_token_file_parse_faults (value, &mask)) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "invalid --fault-inject-token-file value: %s", value);
    return FALSE;
  }
  /* A repeated flag adds to the armed set, as the comma form does; the
   * warning is printed once, by the first use. */
  guint armed = wyctl_token_file_armed_faults ();
  if (armed == 0)
    g_printerr ("wyctl: WARNING: token-file write fault injection ARMED; "
        "test only, not for production\n");
  wyctl_token_file_arm_faults_once (armed | mask);
  return TRUE;
}

/* #1551 test-only companion: run the next N protected writes with every
 * fault point suspended, so the armed faults land on a later write, such as
 * the access file of a login pair. It arms nothing itself, so it prints no
 * warning; --fault-inject-token-file does. A repeated flag replaces the
 * count; it does not add to it. */
static gboolean
wyctl_fault_inject_token_file_skip_cb (const gchar *option_name,
    const gchar *value, gpointer data, GError **error)
{
  (void) option_name;
  (void) data;
  guint64 count = 0;
  if (!g_ascii_string_to_unsigned (value, 10, 0, G_MAXUINT, &count, NULL)) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "invalid --fault-inject-token-file-skip value: %s", value);
    return FALSE;
  }
  wyctl_token_file_fault_skip_protected_writes ((guint) count);
  return TRUE;
}
#endif

int
main (int argc, char **argv)
{
  g_auto (WyctlOptions) opts = { 0 };
  GOptionEntry entries[] = {
    {"daemon-url", 0, 0, G_OPTION_ARG_STRING, &opts.daemon_url,
     "Daemon URL", "URL"},
    {"timeout-ms", 0, 0, G_OPTION_ARG_STRING, &opts.timeout_ms_arg,
     "Daemon probe timeout in milliseconds", "N"},
    {"ca-file", 0, 0, G_OPTION_ARG_FILENAME, &opts.ca_file,
     "Trust this CA bundle for Wyrelog HTTPS", "FILE"},
    {"remote-ca-file", 0, 0, G_OPTION_ARG_FILENAME, &opts.ca_file,
     "Trust this CA bundle for Wyrelog HTTPS", "FILE"},
    {"remote-tls", 0, 0, G_OPTION_ARG_STRING, &opts.remote_tls,
     "Data transport: on (default) or off to allow plaintext HTTP", "MODE"},
    {"remote-tls-verify", 0, 0, G_OPTION_ARG_STRING, &opts.remote_tls_verify,
     "Data HTTPS verification: on (default) or off", "MODE"},
    {"allow-remote-http", 0, 0, G_OPTION_ARG_NONE, &opts.allow_remote_http,
     "Allow plaintext to the supplied development daemon URL", NULL},
    {"version", 0, 0, G_OPTION_ARG_NONE, &opts.show_version,
     "Print version and exit", NULL},
#if defined (WYL_ENABLE_FAULT_INJECTION) && !defined (G_OS_WIN32)
    {"fault-inject-token-file", 0, G_OPTION_FLAG_HIDDEN, G_OPTION_ARG_CALLBACK,
     (gpointer) wyctl_fault_inject_token_file_cb,
     "Test only: fail the named token-file write steps once", "LIST"},
    {"fault-inject-token-file-skip", 0, G_OPTION_FLAG_HIDDEN,
     G_OPTION_ARG_CALLBACK,
     (gpointer) wyctl_fault_inject_token_file_skip_cb,
     "Test only: let N protected token-file writes pass unfaulted", "N"},
#endif
    {NULL}
  };
  g_autoptr (GError) error = NULL;
  g_autoptr (GOptionContext) context =
      g_option_context_new ("COMMAND - wyrelog control client");
  g_option_context_add_main_entries (context, entries, NULL);
  g_option_context_set_summary (context,
      "Commands:\n"
      "  status                     Check daemon health and readiness\n"
      "  policy                     Check decisions and manage permissions/roles\n"
      "  profile                    Report the daemon's profile\n"
      "  tenant                     Show, create, transfer, seal and unseal tenants\n"
      "  graph                      Create, list and seal fact graphs\n"
      "  fact                       Manage schemas, facts, quotas, and restores\n"
      "  datalog                    Query stored facts\n"
      "  audit                      Query the audit trail\n"
      "  key                        Inspect and rotate policy keys\n"
      "  mfa                        Enroll or reset TOTP factors\n"
      "  auth                       Exchange credentials and manage human sessions\n"
      "  service-management         Arm the service-management authority\n"
      "  user                       Manage human users\n"
      "  service-principal          Manage service principals\n"
      "  service-credential         Manage service credentials\n"
      "  service-permission-closure Inspect or apply permission closures");
  g_option_context_set_strict_posix (context, TRUE);

  if (!g_option_context_parse (context, &argc, &argv, &error)) {
    g_printerr ("wyctl: %s\n", error->message);
    return 2;
  }

  /* Open the GSettings handle once and thread it into every
   * subcommand via WyctlOptions so the resolver can supply defaults
   * for unset CLI flags. NULL when the schema is missing or the
   * operator set WYCTL_DISABLE_GSETTINGS=1; the resolver tolerates
   * that and degrades to CLI-only. */
  wyctl_enable_settings_diagnostics ();
  g_autoptr (GSettings) settings = wyctl_open_settings ();
  opts.settings = settings;

  gboolean data_exchange = argc > 2 && g_str_equal (argv[1], "auth")
      && g_str_equal (argv[2], "data-token");
  gboolean data_operation = data_exchange || (argc > 2
      && ((g_str_equal (argv[1], "datalog") && g_str_equal (argv[2], "query"))
      || (g_str_equal (argv[1], "fact") && (g_str_equal (argv[2], "put")
      || g_str_equal (argv[2], "retract") || g_str_equal (argv[2], "update")))));
  if (data_operation && opts.daemon_url == NULL && !opts.allow_remote_http
      && opts.remote_tls == NULL && opts.remote_tls_verify == NULL) {
    g_autofree gchar *saved_url = wyctl_resolve_string_option (NULL, settings, "daemon-url");
    if (saved_url != NULL) {
      opts.remote_tls = wyctl_resolve_string_option (NULL, settings, "remote-tls");
      opts.remote_tls_verify = wyctl_resolve_string_option (NULL, settings, "remote-tls-verify");
      if (opts.ca_file == NULL)
        opts.ca_file = wyctl_resolve_string_option (NULL, settings, "remote-ca-file");
      if (opts.remote_tls != NULL || opts.remote_tls_verify != NULL || opts.ca_file != NULL)
        opts.daemon_url = g_steal_pointer (&saved_url);
    }
  }
  gboolean configured_transport = opts.remote_tls != NULL || opts.remote_tls_verify != NULL;
  opts.data_client = data_exchange || (data_operation && (configured_transport || opts.allow_remote_http));
  if (configured_transport && (!data_operation || opts.daemon_url == NULL
      || !wyl_client_human_url_is_allowed (opts.daemon_url, TRUE))) {
    g_printerr ("wyctl: remote TLS options require a configured daemon URL and a data command\n");
    return 2;
  }
  if ((opts.remote_tls != NULL && !g_str_equal (opts.remote_tls, "on") && !g_str_equal (opts.remote_tls, "off"))
      || (opts.remote_tls_verify != NULL && !g_str_equal (opts.remote_tls_verify, "on")
      && !g_str_equal (opts.remote_tls_verify, "off"))) {
    g_printerr ("wyctl: remote TLS option values must be on or off\n");
    return 2;
  }
  if (g_strcmp0 (opts.remote_tls_verify, "off") == 0
      && (opts.ca_file != NULL || !g_str_has_prefix (opts.daemon_url, "https://"))) {
    g_printerr ("wyctl: verification off requires an HTTPS URL and no CA override\n");
    return 2;
  }
  if (opts.allow_remote_http && opts.daemon_url == NULL) {
    g_printerr ("wyctl: --allow-remote-http requires an explicit --daemon-url\n");
    return 2;
  }
  if (opts.ca_file != NULL) {
    g_autofree gchar *ca_path = g_canonicalize_filename (opts.ca_file, NULL);
    opts.tls_database = g_tls_file_database_new (ca_path, &error);
    if (opts.tls_database == NULL) {
      g_printerr ("wyctl: cannot load HTTPS CA: %s\n", error->message);
      return 2;
    }
  }

  if (opts.show_version) {
    g_print ("%s\n", wyrelog_version_string ());
    return 0;
  }

  if (argc < 2) {
    g_autofree gchar *help = g_option_context_get_help (context, TRUE, NULL);
    g_printerr ("%s", help);
    return 2;
  }

  if (g_strcmp0 (argv[1], "status") == 0)
    return run_status (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "policy") == 0)
    return run_policy (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "profile") == 0)
    return run_profile (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "tenant") == 0)
    return run_tenant (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "graph") == 0)
    return run_graph (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "fact") == 0)
    return run_fact (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "datalog") == 0)
    return run_datalog (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "audit") == 0)
    return run_audit (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "key") == 0)
    return run_key (argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "mfa") == 0)
    return run_mfa (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "auth") == 0)
    return run_auth (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "service-management") == 0)
    return run_service_management (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "user") == 0)
    return run_user (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "service-principal") == 0)
    return run_service_principal (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "service-credential") == 0)
    return run_service_credential (&opts, argc - 1, argv + 1);
  if (g_strcmp0 (argv[1], "service-permission-closure") == 0)
    return run_service_permission_closure (argc - 1, argv + 1);

  g_printerr ("wyctl: unknown command: %s\n", argv[1]);
  return 2;
}
