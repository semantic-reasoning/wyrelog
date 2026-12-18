/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "test-exit-status.h"

#include <glib.h>
#include <string.h>

#include "wyrelog/fact/offline-restore-journal-private.h"

#define OP "018f22d0-7b6d-7a5b-8c31-123456789abc"
#define OLD_PROVISION "018f22d0-7b6d-7a5b-8c31-123456789abd"
#define SECOND_PROVISION "018f22d0-7b6d-7a5b-8c31-123456789abe"
#define FIRST_REPLACEMENT "018f22d0-7b6d-7a5b-8c31-123456789abf"
#define SECOND_REPLACEMENT "018f22d0-7b6d-7a5b-8c31-123456789ac0"

static WylFactArtifactInventoryIdentity
identity (guint64 object)
{
  WylFactArtifactInventoryIdentity value = {
    .domain = 1, .object = object, .object_width = 0,
  };
  return value;
}

static GBytes *
manifest_bytes (gboolean two_graphs)
{
  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init
        (&manifest, "tenant-a", 7), ==, WYRELOG_E_OK);
  WylFactOfflineBackupArtifact first = {
    .graph_id = "alpha", .store_uuid = "store-alpha",
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = "schema-alpha", .logical_bytes = 10,
    .physical_bytes = 4096, .checksum = "sha256:alpha",
  };
  WylFactOfflineBackupArtifact second = {
    .graph_id = "zeta", .store_uuid = "store-zeta",
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = "schema-zeta", .logical_bytes = 20,
    .physical_bytes = 8192, .checksum = "sha256:zeta",
  };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add
        (&manifest, &first), ==, WYRELOG_E_OK);
  if (two_graphs)
    g_assert_cmpint (wyl_fact_offline_backup_manifest_add
          (&manifest, &second), ==, WYRELOG_E_OK);
  GBytes *bytes = NULL;
  g_assert_cmpint (wyl_fact_offline_backup_manifest_encode
        (&manifest, &bytes), ==, WYRELOG_E_OK);
  wyl_fact_offline_backup_manifest_clear (&manifest);
  return bytes;
}

static GPtrArray *
target_graphs (void)
{
  GPtrArray *targets = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_restore_target_graph_free);
  WylFactOfflineRestoreTargetGraph *alpha = g_new0
        (WylFactOfflineRestoreTargetGraph, 1);
  alpha->graph_id = g_strdup ("alpha");
  alpha->lifecycle_generation = 11;
  alpha->reconciliation_generation = 12;
  alpha->expected_main_identity = identity (101);
  g_ptr_array_add (targets, alpha);
  WylFactOfflineRestoreTargetGraph *zeta = g_new0
        (WylFactOfflineRestoreTargetGraph, 1);
  zeta->graph_id = g_strdup ("zeta");
  zeta->lifecycle_generation = 21;
  zeta->reconciliation_generation = 22;
  zeta->expected_main_absent = TRUE;
  g_ptr_array_add (targets, zeta);
  return targets;
}

static void
round_trip_and_scope (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal.graphs->len, ==, 2);
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &encoded), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournal decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (encoded, &decoded), ==, WYRELOG_E_OK);
  g_assert_cmpstr (decoded.operation_uuid, ==, OP);
  g_assert_cmpstr (decoded.tenant_id, ==, "tenant-a");
  g_assert_cmpuint (decoded.graphs->len, ==, 2);
  g_autoptr (GBytes) reencoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&decoded, &reencoded), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (encoded, reencoded));
  wyl_fact_offline_restore_journal_clear (&decoded);
  wyl_fact_offline_restore_journal_clear (&journal);

  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "zeta", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal.graphs->len, ==, 1);
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (journal.graphs, 0);
  g_assert_cmpstr (graph->graph_id, ==, "zeta");
  wyl_fact_offline_restore_journal_clear (&journal);
}

static void
schema_transition_round_trip (void)
{
  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init
        (&manifest, "tenant-a", 7), ==, WYRELOG_E_OK);
  g_autoptr (GPtrArray) selections = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_backup_schema_selection_free);
  WylFactOfflineBackupSchemaSelection *selected = g_new0
        (WylFactOfflineBackupSchemaSelection, 1);
  selected->namespace_id = g_strdup ("shop");
  selected->relation_name = g_strdup ("orders");
  selected->schema_version = 2;
  g_ptr_array_add (selections, selected);
  WylFactOfflineBackupArtifact artifact = {
    .graph_id = "alpha", .store_uuid = "store-alpha",
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = "schema-new", .logical_bytes = 10,
    .physical_bytes = 4096, .checksum = "sha256:alpha",
    .schema_selections = selections,
  };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add
        (&manifest, &artifact), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) manifest_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_backup_manifest_encode
        (&manifest, &manifest_blob), ==, WYRELOG_E_OK);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreTargetGraph *target = g_ptr_array_index (targets, 0);
  target->old_schema_digest = g_strdup ("schema-old");
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal,
      manifest_blob, OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha",
      31, 32, targets, WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &encoded), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournal decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (encoded, &decoded), ==, WYRELOG_E_OK);
  const WylFactOfflineRestoreJournalGraph *graph =
      g_ptr_array_index (decoded.graphs, 0);
  g_assert_cmpstr (graph->old_schema_digest, ==, "schema-old");
  g_assert_cmpstr (graph->schema_digest, ==, "schema-new");
  g_assert_cmpuint (graph->schema_selections->len, ==, 1);
  const WylFactOfflineBackupSchemaSelection *actual =
      g_ptr_array_index (graph->schema_selections, 0);
  g_assert_cmpstr (actual->namespace_id, ==, "shop");
  g_assert_cmpstr (actual->relation_name, ==, "orders");
  g_assert_cmpuint (actual->schema_version, ==, 2);
  g_autoptr (GBytes) reencoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&decoded, &reencoded), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (encoded, reencoded));
  wyl_fact_offline_restore_journal_clear (&decoded);
  wyl_fact_offline_restore_journal_clear (&journal);
  wyl_fact_offline_backup_manifest_clear (&manifest);
}

static void
provisioned_handoff_binding (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (FALSE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) v1 = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &v1), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_provisioned_old
        (&journal, "alpha", OLD_PROVISION), ==,
      WYRELOG_E_POLICY);
  WylFactArtifactInventoryIdentity stage = identity (201);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
        (&journal, "alpha"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_POLICY);
  /* A pre-existing v1 COMMIT remains decodable but cannot be driven. */
  journal.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT;
  g_autoptr (GBytes) legacy_commit = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &legacy_commit), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournal legacy = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (legacy_commit,
      &legacy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&legacy), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_REFUSE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&legacy,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED), ==,
      WYRELOG_E_POLICY);
  WylFactOfflineRestoreJournal forged_successor = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (legacy_commit,
      &forged_successor), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournalGraph *forged_graph = g_ptr_array_index
        (forged_successor.graphs, 0);
  forged_graph->pending_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED;
  forged_graph->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
  forged_successor.revision++;
  g_autoptr (GBytes) forged_bytes = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&forged_successor, &forged_bytes), ==, WYRELOG_E_OK);
  g_assert_false (wyl_fact_offline_restore_journal_is_legal_successor
        (&legacy, &forged_successor));
  wyl_fact_offline_restore_journal_clear (&forged_successor);
  wyl_fact_offline_restore_journal_clear (&legacy);
  journal.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_NONE;
  g_autoptr (GBytes) before = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &before), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournal original = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (before,
      &original), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_provisioned_old
        (&journal, "alpha", "018f22d0-7b6d-4a5b-8c31-123456789abe"), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_provisioned_old
        (&journal, "alpha", OLD_PROVISION), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (journal.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&original, &journal));
  g_autoptr (GBytes) v2 = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &v2), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournal decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (v2,
      &decoded), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (decoded.graphs, 0);
  g_assert_cmpstr (graph->old_provisioning_uuid, ==, OLD_PROVISION);
  gsize v2_size = 0;
  const gchar *v2_text = g_bytes_get_data (v2, &v2_size);
  const gchar *checksum_line = g_strstr_len (v2_text, v2_size, "checksum=");
  g_assert_nonnull (checksum_line);
  g_autofree gchar *prefix = g_strndup (v2_text,
          (gsize) (checksum_line - v2_text));
  g_autofree gchar *replacement = g_strdup_printf ("|%s\n", OLD_PROVISION);
  g_autofree gchar *replacement_extra = g_strdup_printf ("|%s|extra\n",
          OLD_PROVISION);
  const gchar *old_field = g_strstr_len (prefix, -1, replacement);
  g_assert_nonnull (old_field);
  g_autoptr (GString) malformed_builder = g_string_new_len (prefix,
          (gssize) (old_field - prefix));
  g_string_append (malformed_builder, replacement_extra);
  g_string_append (malformed_builder, old_field + strlen (replacement));
  const gchar *malformed_prefix = malformed_builder->str;
  g_autofree gchar *malformed_digest = g_compute_checksum_for_string
        (G_CHECKSUM_SHA256, malformed_prefix, -1);
  g_autofree gchar *malformed_text = g_strdup_printf ("%schecksum=%s\n",
          malformed_prefix, malformed_digest);
  g_autoptr (GBytes) malformed = g_bytes_new (malformed_text,
          strlen (malformed_text));
  WylFactOfflineRestoreJournal malformed_journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (malformed,
      &malformed_journal), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&decoded,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_POLICY);
  graph->old_provisioning_uuid[0] = 'x';
  g_autoptr (GBytes) invalid = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&decoded,
      &invalid), ==, WYRELOG_E_INVALID);
  wyl_fact_offline_restore_journal_clear (&decoded);
  wyl_fact_offline_restore_journal_clear (&original);
  wyl_fact_offline_restore_journal_clear (&journal);
}

static void
tenant_provisioned_binding (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreTargetGraph *zeta = g_ptr_array_index (targets, 1);
  zeta->expected_main_absent = FALSE;
  zeta->expected_main_identity = identity (102);
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) legacy = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &legacy), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity alpha_stage = identity (201);
  WylFactArtifactInventoryIdentity zeta_stage = identity (202);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &alpha_stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
        (&journal, "alpha"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&journal, "alpha", OLD_PROVISION), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "zeta", &zeta_stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
        (&journal, "zeta"), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) prebind = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &prebind), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) before = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (prebind,
      &before), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&journal, "alpha", OLD_PROVISION), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&before, &journal));
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_POLICY);
  g_autoptr (GBytes) partial = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &partial), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) abort_partial = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (partial,
      &abort_partial), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&abort_partial,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) abort_bytes = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&abort_partial,
      &abort_bytes), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&abort_partial),
      ==, WYL_FACT_OFFLINE_RESTORE_RECOVERY_ROLLBACK);
  g_auto (WylFactOfflineRestoreJournal) resumed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (partial,
      &resumed), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) reencoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&resumed,
      &reencoded), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (partial, reencoded));
  resumed.scope = WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH;
  g_autoptr (GBytes) invalid = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&resumed,
      &invalid), ==, WYRELOG_E_INVALID);
  resumed.scope = WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT;
  resumed.policy_generation_published = TRUE;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&resumed,
      &invalid), ==, WYRELOG_E_INVALID);
  resumed.policy_generation_published = FALSE;
  WylFactOfflineRestoreJournalGraph *resumed_zeta =
      g_ptr_array_index (resumed.graphs, 1);
  resumed_zeta->old_provisioning_uuid = g_strdup (OLD_PROVISION);
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&resumed,
      &invalid), ==, WYRELOG_E_INVALID);
  g_clear_pointer (&resumed_zeta->old_provisioning_uuid, g_free);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&resumed, "alpha", OLD_PROVISION), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&resumed, "zeta", OLD_PROVISION), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&resumed, "zeta", SECOND_PROVISION), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&journal, &resumed));
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&resumed,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&resumed), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_autoptr (GBytes) complete = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&resumed,
      &complete), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (complete,
      &decoded), ==, WYRELOG_E_OK);
  g_assert_cmpuint (decoded.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION);
}

static void
tenant_replacement_binding (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreTargetGraph *zeta = g_ptr_array_index (targets, 1);
  zeta->expected_main_absent = FALSE;
  zeta->expected_main_identity = identity (102);
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  for (guint i = 0; i < 2; i++) {
    const gchar *id = i == 0 ? "alpha" : "zeta";
    WylFactArtifactInventoryIdentity staged = identity (201 + i);
    g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
          (&journal, id, &staged), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
          (&journal, id), ==, WYRELOG_E_OK);
  }
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&journal, "alpha", OLD_PROVISION), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (&journal, "zeta", SECOND_PROVISION), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreTenantReplacementBinding first = {
    "alpha", FIRST_REPLACEMENT
  };
  WylFactOfflineRestoreTenantReplacementBinding second = {
    "zeta", SECOND_REPLACEMENT
  };
  g_autoptr (GPtrArray) bindings = g_ptr_array_new ();
  g_ptr_array_add (bindings, &first);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (&journal, bindings), ==, WYRELOG_E_POLICY);
  g_ptr_array_add (bindings, &second);
  second.replacement_provisioning_uuid = OLD_PROVISION;
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (&journal, bindings), ==, WYRELOG_E_POLICY);
  second.replacement_provisioning_uuid = FIRST_REPLACEMENT;
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (&journal, bindings), ==, WYRELOG_E_POLICY);
  second.replacement_provisioning_uuid = SECOND_REPLACEMENT;
  second.graph_id = "alpha";
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (&journal, bindings), ==, WYRELOG_E_POLICY);
  second.graph_id = "zeta";
  for (guint i = 0; i < 2; i++) {
    WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
          (journal.graphs, i);
    graph->transition_state =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
    graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
    graph->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  }
  g_autoptr (GBytes) before_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &before_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) before = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (before_blob,
      &before), ==, WYRELOG_E_OK);
  guint64 revision = journal.revision;
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (&journal, bindings), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal.revision, ==, revision + 1);
  g_assert_cmpuint (journal.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&before, &journal));
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &encoded), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (encoded,
      &decoded), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&decoded), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpstr (((WylFactOfflineRestoreJournalGraph *)
      g_ptr_array_index (decoded.graphs, 1))->replacement_provisioning_uuid,
      ==, SECOND_REPLACEMENT);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (&journal, bindings), ==, WYRELOG_E_POLICY);
  g_autoptr (GBytes) v6_roundtrip = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&decoded,
      &v6_roundtrip), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (encoded, v6_roundtrip));
  guint64 selected_revision = journal.revision;
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_replacements_selected
        (&journal), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION);
  g_assert_cmpuint (journal.revision, ==, selected_revision + 1);
  g_assert_true (journal.replacement_selected_pending_cleanup);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&decoded, &journal));
  g_autoptr (GBytes) selected_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &selected_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) selected = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (selected_blob,
      &selected), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&selected), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_autoptr (GBytes) selected_roundtrip = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &selected_roundtrip), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (selected_blob, selected_roundtrip));
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_replacements_selected
        (&journal), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_tenant_selected_finalize
        (&journal, "alpha"), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&selected, &journal));
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_tenant_selected_finalize
        (&journal, "zeta"), ==, WYRELOG_E_POLICY);
  g_autoptr (GBytes) pending_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &pending_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) pending = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (pending_blob,
      &pending), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_tenant_selected_finalize
        (&journal, "alpha"), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&pending, &journal));
  g_autoptr (GBytes) finalized_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &finalized_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) finalized = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (finalized_blob,
      &finalized), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_tenant_selected_finalize
        (&finalized, "zeta"), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&journal, &finalized));
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_tenant_selected_finalize
        (&finalized, "zeta"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&finalized), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&finalized,
      "zeta", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE), ==,
      WYRELOG_E_POLICY);
  g_autoptr (GBytes) all_finalized_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&finalized,
      &all_finalized_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) all_finalized = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (all_finalized_blob, &all_finalized), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_policy_published
        (&finalized), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_selected_published
        (&journal), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_selected_published
        (&finalized), ==, WYRELOG_E_OK);
  g_assert_cmpuint (finalized.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION);
  g_assert_cmpuint (finalized.revision, ==, all_finalized.revision + 1);
  g_assert_true (finalized.policy_generation_published);
  g_assert_true (finalized.lifecycle_handoff_complete);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&all_finalized, &finalized));
  g_autoptr (GBytes) tenant_published_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&finalized,
      &tenant_published_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) tenant_published = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (tenant_published_blob, &tenant_published), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) published_roundtrip = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&tenant_published, &published_roundtrip), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (tenant_published_blob,
      published_roundtrip));
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery
        (&tenant_published), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_selected_published
        (&tenant_published), ==, WYRELOG_E_POLICY);
  tenant_published.policy_generation_published = FALSE;
  g_autoptr (GBytes) invalid_published = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&tenant_published, &invalid_published), ==, WYRELOG_E_INVALID);
  tenant_published.policy_generation_published = TRUE;
  WylFactOfflineRestoreJournalGraph *published_graph =
      g_ptr_array_index (tenant_published.graphs, 0);
  published_graph->transition_state =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
  published_graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
  published_graph->transition_terminal = FALSE;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&tenant_published, &invalid_published), ==, WYRELOG_E_INVALID);
  WylFactOfflineRestoreJournalGraph *changed = g_ptr_array_index
        (selected.graphs, 0);
  g_autofree gchar *original_store = g_strdup (changed->store_uuid);
  g_free (changed->store_uuid);
  changed->store_uuid = g_strdup ("forged-store");
  g_assert_false (wyl_fact_offline_restore_journal_is_legal_successor
        (&decoded, &selected));
  g_free (changed->store_uuid);
  changed->store_uuid = g_strdup (original_store);
  selected.replacement_selected_pending_cleanup = FALSE;
  g_autoptr (GBytes) invalid = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &invalid), ==, WYRELOG_E_INVALID);
  selected.replacement_selected_pending_cleanup = TRUE;
  changed->pending_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE;
  changed->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &invalid), ==, WYRELOG_E_INVALID);
  changed->pending_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE;
  changed->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  g_free (changed->replacement_provisioning_uuid);
  changed->replacement_provisioning_uuid = g_strdup (OLD_PROVISION);
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &invalid), ==, WYRELOG_E_INVALID);
}

static void
admission_is_fail_closed (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreAdmissionEvidence evidence = {
    .operation_uuid = OP, .tenant_id = "tenant-a",
    .tenant_lifecycle_generation = 31,
    .tenant_reconciliation_generation = 32,
    .confirmed = TRUE, .manifest_authenticated = TRUE,
    .target_sealed = TRUE, .target_drained = TRUE,
    .exclusive_root_authority = TRUE, .inventory_stable = TRUE,
  };
  WylFactOfflineRestoreAdmissionGraphEvidence graph_evidence[2] = { 0 };
  g_autoptr (GPtrArray) evidence_graphs = g_ptr_array_new ();
  for (guint i = 0; i < journal.graphs->len; i++) {
    WylFactOfflineRestoreJournalGraph *graph =
        g_ptr_array_index (journal.graphs, i);
    graph_evidence[i].graph_id = graph->graph_id;
    graph_evidence[i].lifecycle_generation =
        graph->destination_lifecycle_generation;
    graph_evidence[i].reconciliation_generation =
        graph->destination_reconciliation_generation;
    graph_evidence[i].expected_main_identity = graph->expected_main_identity;
    graph_evidence[i].staged_main_identity = graph->staged_main_identity;
    g_ptr_array_add (evidence_graphs, &graph_evidence[i]);
  }
  evidence.graphs = evidence_graphs;
  memcpy (evidence.manifest_sha256, journal.manifest_sha256,
      sizeof evidence.manifest_sha256);
  g_assert_cmpint (wyl_fact_offline_restore_classify_admission
        (&journal, &evidence),
      ==, WYL_FACT_OFFLINE_RESTORE_CONFLICT_NONE);
  evidence.unknown_artifacts = 1;
  g_assert_cmpint (wyl_fact_offline_restore_classify_admission
        (&journal, &evidence),
      ==, WYL_FACT_OFFLINE_RESTORE_CONFLICT_UNKNOWN_ARTIFACT);
  evidence.unknown_artifacts = 0;
  graph_evidence[0].lifecycle_generation++;
  g_assert_cmpint (wyl_fact_offline_restore_classify_admission
        (&journal, &evidence), ==,
      WYL_FACT_OFFLINE_RESTORE_CONFLICT_GENERATION);
  graph_evidence[0].lifecycle_generation--;
  graph_evidence[0].expected_main_identity.object++;
  g_assert_cmpint (wyl_fact_offline_restore_classify_admission
        (&journal, &evidence), ==,
      WYL_FACT_OFFLINE_RESTORE_CONFLICT_INVENTORY);
  graph_evidence[0].expected_main_identity.object--;
  evidence.foreign_main = TRUE;
  g_assert_cmpint (wyl_fact_offline_restore_classify_admission
        (&journal, &evidence),
      ==, WYL_FACT_OFFLINE_RESTORE_CONFLICT_FOREIGN_MAIN);
  g_assert_cmpint (wyl_fact_offline_restore_classify_admission (NULL, NULL),
      ==, WYL_FACT_OFFLINE_RESTORE_CONFLICT_AUTHORITY);
  wyl_fact_offline_restore_journal_clear (&journal);
}

static void
imported_provisioned_commit_early_successors (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (FALSE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity stage = identity (201);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
        (&journal, "alpha"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_provisioned_old
        (&journal, "alpha", OLD_PROVISION), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_POLICY);
  journal.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT;
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (journal.graphs, 0);
  graph->durability_unprovable_acknowledged = TRUE;
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED), ==,
      WYRELOG_E_POLICY);
  graph->durability_unprovable_acknowledged = FALSE;
  g_autoptr (GBytes) before = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &before), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) begun = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (before,
      &begun), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&begun,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED), ==,
      WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&journal, &begun));
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&begun), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_autoptr (GBytes) begun_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&begun,
      &begun_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) completed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (begun_blob,
      &completed), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt
        (&completed, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN, FALSE), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&begun, &completed));
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&completed), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&completed,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt
        (&completed, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE, FALSE), ==,
      WYRELOG_E_OK);
  graph = g_ptr_array_index (completed.graphs, 0);
  graph->transition_state =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
  graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
  g_autoptr (GBytes) selected_source = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&completed,
      &selected_source), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) selected = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (selected_source,
      &selected), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) unknown_selection = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (selected_source,
      &unknown_selection), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournalGraph *unknown_graph =
      g_ptr_array_index (unknown_selection.graphs, 0);
  unknown_graph->pending_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
  unknown_graph->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN;
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_replacement_selected
        (&unknown_selection), ==, WYRELOG_E_POLICY);
  graph->durability_unprovable_acknowledged = TRUE;
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_replacement_selected
        (&completed), ==, WYRELOG_E_POLICY);
  graph->durability_unprovable_acknowledged = FALSE;
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_replacement_selected
        (&selected), ==, WYRELOG_E_OK);
  g_assert_cmpuint (selected.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_SELECTED_VERSION);
  g_assert_true (selected.replacement_selected_pending_cleanup);
  selected.replacement_selected_pending_cleanup = FALSE;
  g_autoptr (GBytes) invalid_selected = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &invalid_selected), ==, WYRELOG_E_INVALID);
  selected.replacement_selected_pending_cleanup = TRUE;
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&completed, &selected));
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&selected), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_autoptr (GBytes) selected_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &selected_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) selected_reloaded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (selected_blob,
      &selected_reloaded), ==, WYRELOG_E_OK);
  g_assert_true (selected_reloaded.replacement_selected_pending_cleanup);
  g_auto (WylFactOfflineRestoreJournal) selected_begun = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (selected_blob,
      &selected_begun), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt
        (&selected_begun, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE),
      ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&selected_reloaded, &selected_begun));
  g_autoptr (GBytes) selected_begun_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected_begun,
      &selected_begun_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) selected_completed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (selected_begun_blob, &selected_completed), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt
        (&selected_completed, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&selected_begun, &selected_completed));
  g_autoptr (GBytes) selected_completed_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&selected_completed, &selected_completed_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) policy_published = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (selected_completed_blob, &policy_published), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_policy_published
        (&selected_reloaded), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_policy_published
        (&policy_published), ==, WYRELOG_E_OK);
  g_assert_cmpuint (policy_published.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_PUBLISHED_VERSION);
  g_assert_true (policy_published.policy_generation_published);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&selected_completed, &policy_published));
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery
        (&policy_published), ==, WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_autoptr (GBytes) policy_published_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&policy_published, &policy_published_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) handoff = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (policy_published_blob, &handoff), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_lifecycle_handoff
        (&handoff), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&policy_published, &handoff));
  g_autoptr (GBytes) handoff_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&handoff,
      &handoff_blob), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) handoff_reloaded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (handoff_blob,
      &handoff_reloaded), ==, WYRELOG_E_OK);
  g_assert_true (handoff_reloaded.lifecycle_handoff_complete);
  handoff_reloaded.policy_generation_published = FALSE;
  g_autoptr (GBytes) invalid_handoff = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&handoff_reloaded,
      &invalid_handoff), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_replacement_selected
        (&selected_reloaded), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&completed,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&completed), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
}

static void
complete_step (WylFactOfflineRestoreJournal *journal, const gchar *graph_id,
    WylFactArtifactMainTransitionOp operation,
    WylFactArtifactMainTransitionState state,
    WylFactArtifactMainTransitionOp next_operation, gboolean terminal)
{
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt
        (journal, graph_id, operation), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt
        (journal, graph_id, state, next_operation, terminal), ==,
      WYRELOG_E_OK);
}

static void
not_applied_attempt_is_retryable (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity stage = identity (201);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_record_not_applied
        (&journal, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED),
      ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE), ==,
      WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) before = { 0 };
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &encoded), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (encoded, &before),
      ==, WYRELOG_E_OK);
  guint64 revision = journal.revision;
  g_assert_cmpint (wyl_fact_offline_restore_journal_record_not_applied
        (&journal, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH),
      ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (journal.revision, ==, revision);
  g_assert_cmpint (wyl_fact_offline_restore_journal_record_not_applied
        (&journal, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE),
      ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal.revision, ==, revision + 1);
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (journal.graphs, 0);
  g_assert_cmpint (graph->attempt, ==, WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED);
  g_assert_cmpint (graph->pending_op, ==, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE);
  g_assert_cmpint (graph->next_op, ==, WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE);
  g_assert_cmpint (graph->transition_state, ==, WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY);
  g_assert_cmpuint (graph->staged_main_identity.domain, ==, stage.domain);
  g_assert_cmpuint (graph->staged_main_identity.object, ==, stage.object);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&before, &journal));
  graph->destination_lifecycle_generation++;
  g_assert_false (wyl_fact_offline_restore_journal_is_legal_successor
        (&before, &journal));
  graph->destination_lifecycle_generation--;
  g_assert_cmpint (wyl_fact_offline_restore_journal_record_not_applied
        (&journal, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE),
      ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  journal.revision = G_MAXUINT64;
  g_assert_cmpint (wyl_fact_offline_restore_journal_record_not_applied
        (&journal, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE),
      ==, WYRELOG_E_POLICY);
}

static void
decision_barrier_and_recovery (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_ROLLBACK);
  WylFactArtifactInventoryIdentity alpha_stage = identity (201);
  WylFactArtifactInventoryIdentity zeta_stage = {
    .domain = 2, .object_width = 16,
    .object_bytes = { 0xca, 0xfe, 0xba, 0xbe },
  };
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &alpha_stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
        (&journal, "alpha"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "zeta", &zeta_stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
        (&journal, "zeta"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_autoptr (GBytes) before_rejection = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &before_rejection), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE), ==,
      WYRELOG_E_POLICY);
  g_autoptr (GBytes) after_rejection = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &after_rejection), ==, WYRELOG_E_OK);
  g_assert_true (g_bytes_equal (before_rejection, after_rejection));
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN, FALSE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE, FALSE), ==,
      WYRELOG_E_OK);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR, FALSE);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, FALSE);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR, FALSE);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE, FALSE);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);

  complete_step (&journal, "zeta",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH, FALSE);
  complete_step (&journal, "zeta",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR, FALSE);
  complete_step (&journal, "zeta",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE, FALSE);
  complete_step (&journal, "zeta",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_FINALIZED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_lifecycle_handoff
        (&journal), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_policy_published
        (&journal), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_lifecycle_handoff
        (&journal), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_INSPECT_ONLY);
  wyl_fact_offline_restore_journal_clear (&journal);
}

static void
windows_zero_domain_stage_round_trip (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity stage = {
    .object_width = 16, .object_bytes = { [15] = 1 },
  };
#ifdef __APPLE__
  /* #1303: Darwin binds only a recorded st_dev; the Windows shape is planted
   * so its encoding is still covered. */
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &stage), ==, WYRELOG_E_POLICY);
  ((WylFactOfflineRestoreJournalGraph *) g_ptr_array_index (journal.graphs,
  0))->staged_main_identity = stage;
  journal.revision++;
#else
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &stage), ==, WYRELOG_E_OK);
#endif
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &encoded), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (encoded, &decoded), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (decoded.graphs, 0);
  g_assert_cmpuint (graph->staged_main_identity.domain, ==, 0);
  g_assert_cmpuint (graph->staged_main_identity.object, ==, 0);
  g_assert_cmpuint (graph->staged_main_identity.object_width, ==, 16);
  g_assert_cmpmem (graph->staged_main_identity.object_bytes,
      sizeof graph->staged_main_identity.object_bytes,
      stage.object_bytes, sizeof stage.object_bytes);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&decoded,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_assert_cmpint (graph->next_op, ==,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE);
  g_assert_cmpint (graph->transition_state, ==,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY);
}

static void
rollback_converges (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity staged = identity (301);
  guint64 revision = journal.revision;
  journal.revision = G_MAXUINT64;
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &staged), ==, WYRELOG_E_POLICY);
  WylFactOfflineRestoreJournalGraph *alpha = g_ptr_array_index
        (journal.graphs, 0);
  g_assert_cmpuint (alpha->staged_main_identity.object_width, ==, 0);
  journal.revision = revision;
  WylFactArtifactInventoryIdentity invalid = identity (302);
  invalid.object_width = 8;
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &invalid), ==, WYRELOG_E_POLICY);
  WylFactOfflineRestoreJournalGraph *alpha_graph = g_ptr_array_index
        (journal.graphs, 0);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &alpha_graph->expected_main_identity), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &staged), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity saved_stage =
      alpha_graph->staged_main_identity;
  alpha_graph->staged_main_identity = alpha_graph->expected_main_identity;
  g_autoptr (GBytes) stage_is_main = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &stage_is_main), ==, WYRELOG_E_INVALID);
  alpha_graph->staged_main_identity = saved_stage;
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED), ==,
      WYRELOG_E_POLICY);
  alpha_graph->transition_state =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED;
  alpha_graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_ROLLBACK;
  g_autoptr (GBytes) retained_recovery = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &retained_recovery), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_ROLLBACK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_ROLLBACK), ==,
      WYRELOG_E_OK);
  guint64 attempted_revision = journal.revision;
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt (&journal,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ROLLED_BACK,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE, FALSE), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (journal.revision, ==, attempted_revision);
  g_assert_cmpint (alpha_graph->transition_state, ==,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED);
  g_assert_cmpint (alpha_graph->attempt, ==,
      WYL_FACT_OFFLINE_RESTORE_ATTEMPT_UNKNOWN);
  g_assert_cmpint (wyl_fact_offline_restore_journal_complete_attempt (&journal,
      "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_RETAINED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_ROLLBACK, FALSE), ==,
      WYRELOG_E_OK);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_ROLLBACK,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ROLLED_BACK,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE, FALSE);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ABANDONED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_COMPLETE);

  wyl_fact_offline_restore_journal_clear (&journal);
}

static GBytes *
journal_bytes (const WylFactOfflineRestoreJournal *journal)
{
  GBytes *bytes = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (journal, &bytes),
      ==, WYRELOG_E_OK);
  return bytes;
}

static gboolean
artifact_identity_same (const WylFactArtifactInventoryIdentity *a,
    const WylFactArtifactInventoryIdentity *b)
{
  return a->domain == b->domain && a->object == b->object
         && a->object_width == b->object_width
         && memcmp (a->object_bytes, b->object_bytes,
             sizeof a->object_bytes) == 0;
}

static gboolean
artifact_identity_zero (const WylFactArtifactInventoryIdentity *value)
{
  WylFactArtifactInventoryIdentity zero = { 0 };
  return artifact_identity_same (value, &zero);
}

static void
assert_orphan_refused (WylFactOfflineRestoreJournal *journal,
    const gchar *graph_id, const WylFactArtifactInventoryIdentity *orphan)
{
  g_autoptr (GBytes) before = journal_bytes (journal);
  g_assert_cmpint (wyl_fact_offline_restore_journal_admit_orphan_stage
        (journal, graph_id, orphan), ==, WYRELOG_E_POLICY);
  g_autoptr (GBytes) after = journal_bytes (journal);
  g_assert_true (g_bytes_equal (before, after));
}

static void
assert_orphan_bound_for_retirement (const WylFactOfflineRestoreJournalGraph
    *graph, const WylFactArtifactInventoryIdentity *orphan)
{
  g_assert_true (artifact_identity_same (&graph->staged_main_identity,
      orphan));
  g_assert_cmpint (graph->transition_state, ==,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY);
  g_assert_cmpint (graph->next_op, ==,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE);
  g_assert_false (graph->transition_terminal);
  g_assert_true (graph->resume_forbidden);
  g_assert_false (graph->copied);
  g_assert_cmpint (graph->attempt, ==, WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE);
}

/* #1407: an unbound orphan stage is admitted only as part of a rollback, so
 * the identity the journal now vouches for can only be retired, never
 * committed. */
static void
orphan_stage_admitted_for_rollback (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournalGraph *alpha = g_ptr_array_index
        (journal.graphs, 0);
  WylFactOfflineRestoreJournalGraph *zeta = g_ptr_array_index
        (journal.graphs, 1);
  WylFactArtifactInventoryIdentity orphan = identity (401);
  WylFactArtifactInventoryIdentity invalid = identity (402);
  invalid.object_width = 8;
  WylFactArtifactInventoryIdentity zero = { 0 };

  assert_orphan_refused (&journal, "missing", &orphan);
  assert_orphan_refused (&journal, "alpha", &invalid);
  assert_orphan_refused (&journal, "alpha", &zero);
  assert_orphan_refused (&journal, "alpha", &alpha->expected_main_identity);
  guint64 revision = journal.revision;
  journal.revision = G_MAXUINT64;
  g_assert_cmpint (wyl_fact_offline_restore_journal_admit_orphan_stage
        (&journal, "alpha", &orphan), ==, WYRELOG_E_POLICY);
  g_assert_true (artifact_identity_zero (&alpha->staged_main_identity));
  g_assert_cmpint (journal.decision, ==,
      WYL_FACT_OFFLINE_RESTORE_DECISION_NONE);
  journal.revision = revision;
  journal.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT;
  g_assert_cmpint (wyl_fact_offline_restore_journal_admit_orphan_stage
        (&journal, "alpha", &orphan), ==, WYRELOG_E_POLICY);
  g_assert_true (artifact_identity_zero (&alpha->staged_main_identity));
  g_assert_cmpuint (journal.revision, ==, revision);
  journal.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_NONE;

  /* An undecided graph that is already bound is not an orphan. */
  {
    g_autoptr (GBytes) fresh = journal_bytes (&journal);
    g_auto (WylFactOfflineRestoreJournal) bound = { 0 };
    g_assert_cmpint (wyl_fact_offline_restore_journal_decode (fresh, &bound),
        ==, WYRELOG_E_OK);
    WylFactArtifactInventoryIdentity staged = identity (406);
    g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
          (&bound, "alpha", &staged), ==, WYRELOG_E_OK);
    assert_orphan_refused (&bound, "alpha", &orphan);
  }
  /* Decided while alpha was unbound: the reopen must not take the main's
   * identity, and a zero-identity graph with an attempt or that is not
   * ABANDONED (shapes no legal step produces) is not reopened either. */
  {
    g_autoptr (GBytes) fresh = journal_bytes (&journal);
    g_auto (WylFactOfflineRestoreJournal) decided = { 0 };
    g_assert_cmpint (wyl_fact_offline_restore_journal_decode (fresh,
        &decided), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&decided,
        WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
    WylFactOfflineRestoreJournalGraph *decided_alpha = g_ptr_array_index
          (decided.graphs, 0);
    assert_orphan_refused (&decided, "alpha",
        &decided_alpha->expected_main_identity);
    decided_alpha->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
    assert_orphan_refused (&decided, "alpha", &orphan);
    decided_alpha->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_NONE;
    decided_alpha->transition_state =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY;
    decided_alpha->transition_terminal = FALSE;
    decided_alpha->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE;
    assert_orphan_refused (&decided, "alpha", &orphan);
  }

  /* Undecided: the admission is the rollback decision itself. */
  g_autoptr (GBytes) undecided = journal_bytes (&journal);
  g_auto (WylFactOfflineRestoreJournal) previous = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (undecided,
      &previous), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_admit_orphan_stage
        (&journal, "alpha", &orphan), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&previous, &journal));
  g_assert_cmpuint (journal.revision, ==, revision + 1);
  g_assert_cmpint (journal.decision, ==,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK);
  assert_orphan_bound_for_retirement (alpha, &orphan);
  g_assert_cmpint (zeta->transition_state, ==,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ABANDONED);
  g_assert_true (zeta->transition_terminal);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_ROLLBACK);
  g_autoptr (GBytes) admitted = journal_bytes (&journal);
  WylFactOfflineRestoreJournal decoded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (admitted,
      &decoded), ==, WYRELOG_E_OK);
  wyl_fact_offline_restore_journal_clear (&decoded);
  /* A bound graph is not an orphan, whatever is on disk. */
  assert_orphan_refused (&journal, "alpha", &orphan);
  /* One revision admits one orphan: binding zeta in the same step is not a
   * legal successor of the undecided journal. */
  WylFactArtifactInventoryIdentity second = identity (405);
  zeta->staged_main_identity = second;
  zeta->transition_state = WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_READY;
  zeta->transition_terminal = FALSE;
  zeta->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE;
  /* The shape alone is valid; only the step is refused. */
  g_autoptr (GBytes) doubled = journal_bytes (&journal);
  g_assert_false (wyl_fact_offline_restore_journal_is_legal_successor
        (&previous, &journal));
  wyl_fact_offline_restore_journal_clear (&journal);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (admitted,
      &journal), ==, WYRELOG_E_OK);
  alpha = g_ptr_array_index (journal.graphs, 0);
  zeta = g_ptr_array_index (journal.graphs, 1);
  wyl_fact_offline_restore_journal_clear (&previous);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode (admitted,
      &previous), ==, WYRELOG_E_OK);

  /* Decided: a graph abandoned while unbound reopens for one retirement. */
  WylFactArtifactInventoryIdentity late = identity (403);
  g_assert_cmpint (wyl_fact_offline_restore_journal_admit_orphan_stage
        (&journal, "zeta", &late), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&previous, &journal));
  g_assert_cmpuint (journal.revision, ==, revision + 2);
  assert_orphan_bound_for_retirement (zeta, &late);
  complete_step (&journal, "alpha",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ABANDONED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  complete_step (&journal, "zeta",
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ABANDONED,
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_NONE, TRUE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&journal), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_COMPLETE);
  /* A retired graph keeps its identity, so it is never reopened. */
  WylFactArtifactInventoryIdentity again = identity (404);
  assert_orphan_refused (&journal, "zeta", &again);
}

static void
assert_recorded_domain (const WylFactOfflineRestoreJournalGraph *graph,
    wyrelog_error_t expected_rc, guint64 expected_domain)
{
  guint64 domain = 0xa5;
  g_assert_cmpint (wyl_fact_offline_restore_journal_graph_recorded_domain
        (graph, &domain), ==, expected_rc);
  g_assert_cmpuint (domain, ==, expected_domain);
}

/* #1303: one graph's journal identities carry one recorded device, which
 * the Darwin anchor maps to the live one. */
static void
graph_recorded_domain (void)
{
  WylFactOfflineRestoreJournalGraph graph = { 0 };
  assert_recorded_domain (&graph, WYRELOG_E_OK, 0);

  graph.expected_main_identity = identity (101);
  graph.expected_main_identity.domain = 5;
  assert_recorded_domain (&graph, WYRELOG_E_OK, 5);

  graph.staged_main_identity = identity (201);
  graph.staged_main_identity.domain = 5;
  assert_recorded_domain (&graph, WYRELOG_E_OK, 5);

  graph.staged_main_identity.domain = 6;
  assert_recorded_domain (&graph, WYRELOG_E_POLICY, 0);

  graph.expected_main_absent = TRUE;
  graph.expected_main_identity = (WylFactArtifactInventoryIdentity) { 0 };
  assert_recorded_domain (&graph, WYRELOG_E_OK, 6);

  guint64 domain = 0;
  g_assert_cmpint (wyl_fact_offline_restore_journal_graph_recorded_domain
        (NULL, &domain), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_offline_restore_journal_graph_recorded_domain
        (&graph, NULL), ==, WYRELOG_E_INVALID);
}

#ifdef __APPLE__
static void
assert_darwin_bind_refused (WylFactOfflineRestoreJournal *journal,
    const gchar *graph_id, const WylFactArtifactInventoryIdentity *stage)
{
  g_autoptr (GBytes) before = journal_bytes (journal);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (journal, graph_id, stage), ==, WYRELOG_E_POLICY);
  g_autoptr (GBytes) after = journal_bytes (journal);
  g_assert_true (g_bytes_equal (before, after));
}

/* #1303: a stage minted from a live st_dev that the lens did not translate,
 * or one with no device at all, never enters a Darwin journal. */
static void
darwin_mutators_bind_recorded_domain (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity live = identity (501);
  live.domain = 2;
  WylFactArtifactInventoryIdentity no_device = identity (502);
  no_device.domain = 0;

  assert_darwin_bind_refused (&journal, "alpha", &live);
  assert_darwin_bind_refused (&journal, "alpha", &no_device);
  assert_darwin_bind_refused (&journal, "zeta", &no_device);
  assert_orphan_refused (&journal, "alpha", &live);
  assert_orphan_refused (&journal, "alpha", &no_device);
  assert_orphan_refused (&journal, "zeta", &no_device);

  /* The recorded device binds; with no main any non-zero device does. */
  WylFactArtifactInventoryIdentity recorded = identity (503);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "alpha", &recorded), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
        (&journal, "zeta", &live), ==, WYRELOG_E_OK);
}
#endif

static void
tamper_and_invalid_scope (void)
{
  g_autoptr (GBytes) manifest = manifest_bytes (TRUE);
  g_autoptr (GPtrArray) targets = target_graphs ();
  WylFactOfflineRestoreJournal journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "missing", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==,
      WYRELOG_E_POLICY);
  g_assert_null (journal.graphs);
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      "018F22D0-7B6D-7A5B-8C31-123456789ABC",
      WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==,
      WYRELOG_E_INVALID);

  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&journal, manifest,
      OP, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &encoded), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreJournalGraph *first = g_ptr_array_index
        (journal.graphs, 0);
  WylFactArtifactMainTransitionOp saved_next = first->next_op;
  first->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
  g_autoptr (GBytes) impossible = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&journal, &impossible), ==, WYRELOG_E_INVALID);
  g_assert_null (impossible);
  first->next_op = saved_next;
  gsize length = 0;
  const guint8 *data = g_bytes_get_data (encoded, &length);
  guint8 *changed = g_memdup2 (data, length);
  changed[length / 2] ^= 1;
  g_autoptr (GBytes) tampered = g_bytes_new_take (changed, length);
  WylFactOfflineRestoreJournal decoded;
  memset (&decoded, 0xa5, sizeof decoded);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (tampered, &decoded), ==, WYRELOG_E_POLICY);
  g_assert_null (decoded.graphs);
  g_assert_null (decoded.operation_uuid);
  wyl_fact_offline_restore_journal_clear (&journal);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact/offline-restore/round-trip-scope",
      round_trip_and_scope);
  g_test_add_func ("/fact/offline-restore/schema-transition-round-trip",
      schema_transition_round_trip);
  g_test_add_func ("/fact/offline-restore/provisioned-handoff-binding",
      provisioned_handoff_binding);
  g_test_add_func ("/fact/offline-restore/tenant-provisioned-binding",
      tenant_provisioned_binding);
  g_test_add_func ("/fact/offline-restore/tenant-replacement-binding",
      tenant_replacement_binding);
  g_test_add_func ("/fact/offline-restore/imported-provisioned-early-commit",
      imported_provisioned_commit_early_successors);
  g_test_add_func ("/fact/offline-restore/admission",
      admission_is_fail_closed);
  g_test_add_func ("/fact/offline-restore/decision-recovery",
      decision_barrier_and_recovery);
  g_test_add_func ("/fact/offline-restore/not-applied-retry",
      not_applied_attempt_is_retryable);
  g_test_add_func ("/fact/offline-restore/rollback-converges",
      rollback_converges);
  g_test_add_func ("/fact/offline-restore/windows-zero-domain-stage",
      windows_zero_domain_stage_round_trip);
  g_test_add_func ("/fact/offline-restore/orphan-stage-admission",
      orphan_stage_admitted_for_rollback);
  g_test_add_func ("/fact/offline-restore/graph-recorded-domain",
      graph_recorded_domain);
#ifdef __APPLE__
  g_test_add_func ("/fact/offline-restore/darwin-recorded-domain-binding",
      darwin_mutators_bind_recorded_domain);
#endif
  g_test_add_func ("/fact/offline-restore/tamper-scope",
      tamper_and_invalid_scope);
  return wyl_test_normalize_exit_status (g_test_run ());
}
