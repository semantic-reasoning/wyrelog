/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

#include "wyrelog/error.h"
#include "policy/store-private.h"
#include "fact/store-private.h"

G_BEGIN_DECLS;

/* Open the live secure store handle for a provisioning or active graph.  Reads
 * the graph authority: a provisioning graph is first driven to active by the
 * crash-safe coordinator (idempotent recovery), then the retained pair is
 * opened through the bounded secure filesystem with the authority's exact
 * identity.  A sealed graph IS served: sealing blocks new appends at the
 * request boundary, but the store stays readable and forgettable so erasure
 * and its crash reconciliation still reach it.  A legacy or degraded graph is
 * not served here and returns WYRELOG_E_POLICY -- callers keep the legacy path
 * for legacy graphs. */
wyrelog_error_t wyl_fact_store_open_provisioned_graph
  (wyl_policy_store_t * policy_store, const gchar * fact_root,
    const gchar * tenant_id, const gchar * graph_id, gboolean writable,
    wyl_fact_store_t ** out_store);
wyrelog_error_t wyl_fact_store_open_provisioned_graph_observed
  (wyl_policy_store_t * policy_store, const gchar * fact_root,
    const gchar * tenant_id, const gchar * graph_id, gboolean writable,
    WylFactResourceRecorder * resource_recorder,
    gboolean * out_quota_rejected,
    wyl_fact_store_t ** out_store);
/* The same open for an ACTIVE or SEALED graph that drives no provisioning
 * recovery and reconciles no physical quota.  It still charges and settles
 * the durable concurrent-open reservation, so a full concurrent-open quota
 * answers POLICY.  The offline restore uses it to open and close a restored
 * graph only so its WAL is checkpointed (#1569). */
wyrelog_error_t wyl_fact_store_open_provisioned_graph_no_recovery
  (wyl_policy_store_t * policy_store, const gchar * fact_root,
    const gchar * tenant_id, const gchar * graph_id, gboolean writable,
    wyl_fact_store_t ** out_store);

/* Open a legacy path while charging the same durable concurrent-open
 * reservation used by provisioned graphs.  The returned store owns the
 * reservation and settles it after native DuckDB cleanup. */
wyrelog_error_t wyl_fact_store_open_legacy_graph
  (wyl_policy_store_t * policy_store, const gchar * path,
    const gchar * fact_root, const gchar * tenant_id, const gchar * graph_id,
    gboolean writable, wyl_fact_store_t ** out_store);
wyrelog_error_t wyl_fact_store_open_legacy_graph_observed
  (wyl_policy_store_t * policy_store, const gchar * path,
    const gchar * fact_root, const gchar * tenant_id,
    const gchar * graph_id, gboolean writable,
    WylFactResourceRecorder * resource_recorder,
    gboolean * out_quota_rejected,
    wyl_fact_store_t ** out_store);


/* Recompute only from a live exclusive observation; result survives cleanup errors. */
wyrelog_error_t wyl_fact_store_recompute_graph_physical_quota
  (wyl_policy_store_t *policy, const gchar *fact_root, const gchar *tenant,
    const gchar *graph, WylFactResourceRecorder *recorder, const gchar *actor,
    const gchar *request_id, WylPolicyFactPhysicalQuotaRecomputeResult *out_result);

G_END_DECLS;
