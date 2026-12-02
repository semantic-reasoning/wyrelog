/* SPDX-License-Identifier: GPL-3.0-or-later */
#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif
#include "test-exit-status.h"
#include "human-user-test-support.h"

#include <glib.h>
#include <glib/gstdio.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "fact-restore-predecessor-test.h"
#include "fact-test-support.h"
#include "wyrelog/wyrelog.h"
#include "wyrelog/wyl-request-id-private.h"
#include "wyrelog/fact/graph-locator-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/wyl-handle-private.h"
#include "wyrelog/wyl-keyprovider-file-private.h"

#ifndef G_OS_WIN32
#include <unistd.h>
#endif

#ifndef WYL_TEST_SQLITE_SCHEMA_PATH
#error "WYL_TEST_SQLITE_SCHEMA_PATH must be defined by the build."
#endif

/* Exact released schema immediately before restore selection. */
static const gchar fixture_pre_selected_restore_replacement_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_graph_restore_replacements ("
    "restore_operation_uuid TEXT PRIMARY KEY,"
    "replacement_uuid TEXT NOT NULL UNIQUE CHECK(typeof(replacement_uuid)='text' "
    "AND length(replacement_uuid)=36 AND replacement_uuid=lower(replacement_uuid) "
    "AND substr(replacement_uuid,15,1)='7' AND "
    "substr(replacement_uuid,20,1) GLOB '[89ab]' AND "
    "length(replace(replacement_uuid,'-',''))=32 AND "
    "replace(replacement_uuid,'-','') NOT GLOB '*[^0-9a-f]*' AND "
    "substr(replacement_uuid,9,1)='-' AND substr(replacement_uuid,14,1)='-' "
    "AND substr(replacement_uuid,19,1)='-' AND substr(replacement_uuid,24,1)='-'),"
    "tenant_id TEXT NOT NULL,graph_id TEXT NOT NULL,"
    "old_provisioning_uuid TEXT NOT NULL CHECK(old_provisioning_uuid!=replacement_uuid),"
    "store_uuid TEXT NOT NULL,"
    "tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),"
    "tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),"
    "graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),"
    "graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),"
    "journal_revision INTEGER NOT NULL CHECK(journal_revision>0),"
    "companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),"
    "phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','verified')) ,"
    "attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt>=0),"
    "created_at INTEGER NOT NULL CHECK(created_at>=0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),"
    "UNIQUE(tenant_id,graph_id),UNIQUE(old_provisioning_uuid),"
    "FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));";

static const gchar fixture_restore_replacement_update_guard_pre_promotion_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_restore_replacement_update_guard "
    "BEFORE UPDATE ON fact_graph_restore_replacements BEGIN "
    "SELECT CASE WHEN OLD.phase='selected_pending_cleanup' "
    "OR NEW.restore_operation_uuid IS NOT OLD.restore_operation_uuid "
    "OR NEW.replacement_uuid IS NOT OLD.replacement_uuid "
    "OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.graph_id IS NOT OLD.graph_id "
    "OR NEW.old_provisioning_uuid IS NOT OLD.old_provisioning_uuid "
    "OR NEW.store_uuid IS NOT OLD.store_uuid "
    "OR NEW.tenant_lifecycle_generation IS NOT OLD.tenant_lifecycle_generation "
    "OR NEW.tenant_reconciliation_generation IS NOT OLD.tenant_reconciliation_generation "
    "OR NEW.graph_lifecycle_generation IS NOT OLD.graph_lifecycle_generation "
    "OR NEW.graph_reconciliation_generation IS NOT OLD.graph_reconciliation_generation "
    "OR NEW.journal_revision IS NOT OLD.journal_revision "
    "OR NEW.companion_basename IS NOT OLD.companion_basename "
    "OR NEW.created_at IS NOT OLD.created_at OR NEW.updated_at<OLD.updated_at "
    "OR NEW.attempt<OLD.attempt OR NEW.attempt>OLD.attempt+1 "
    "OR (NEW.attempt!=OLD.attempt AND NEW.phase!=OLD.phase) "
    "OR NOT (NEW.phase=OLD.phase OR "
    "(OLD.phase='reserved' AND NEW.phase='companion_synced') OR "
    "(OLD.phase='companion_synced' AND NEW.phase='verified') OR "
    "(OLD.phase='companion_synced' AND NEW.phase='selected_pending_cleanup' "
    "AND EXISTS(SELECT 1 FROM fact_graph_provisioning AS p "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=NEW.restore_operation_uuid "
    "JOIN fact_offline_restore_graph_claims AS c ON "
    "c.operation_uuid=j.operation_uuid WHERE "
    "p.op_uuid=NEW.replacement_uuid AND p.phase='restore_selected' "
    "AND p.tenant_id=NEW.tenant_id AND p.graph_id=NEW.graph_id "
    "AND p.store_uuid=NEW.store_uuid "
    "AND c.tenant_id=NEW.tenant_id AND c.graph_id=NEW.graph_id "
    "AND j.revision>NEW.journal_revision "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=3' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'replacement_selected=1' || char(10))>0))) "
    "THEN RAISE(ABORT,'invalid restore replacement update') END; END;";

static const gchar fixture_fact_graph_provisioning_update_guard_pre_promotion_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_provisioning_update_guard "
    "BEFORE UPDATE ON fact_graph_provisioning BEGIN "
    "SELECT CASE WHEN OLD.phase='restore_selected' OR NEW.phase='restore_selected' "
    "THEN RAISE(ABORT,'restore selection is recovery owned') END; "
    "SELECT CASE WHEN NEW.updated_at<OLD.updated_at "
    "THEN RAISE(ABORT,'provisioning updated_at regression') END; "
    "SELECT CASE WHEN NEW.attempt<OLD.attempt OR NEW.attempt>OLD.attempt+1 "
    "OR (NEW.attempt!=OLD.attempt AND NEW.phase!=OLD.phase) "
    "THEN RAISE(ABORT,'invalid provisioning retry attempt') END; "
    "SELECT CASE WHEN NOT (NEW.phase=OLD.phase OR "
    "(OLD.phase='reserved' AND NEW.phase IN ('staged','degraded')) OR "
    "(OLD.phase='staged' AND NEW.phase IN ('published','degraded')) OR "
    "(OLD.phase='published' AND NEW.phase IN ('verified','degraded')) OR "
    "(OLD.phase='verified' AND NEW.phase IN ('active','degraded'))) "
    "THEN RAISE(ABORT,'illegal provisioning phase transition') END; "
    "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM fact_graphs AS g "
    "WHERE g.tenant_id=NEW.tenant_id AND g.graph_id=NEW.graph_id AND "
    "g.store_uuid=NEW.store_uuid AND "
    "((NEW.phase IN ('reserved','staged','published','verified') AND "
    "g.lifecycle_state='provisioning' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation) OR "
    /* Terminal records are historical evidence.  Their identity stays
     * immutable, but later normal graph transitions must not invalidate
     * completed provisioning.  A terminal phase transition itself remains
     * exact; only same-phase preservation uses this monotonic predicate. */
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "OLD.phase=NEW.phase AND g.lifecycle_state!='legacy_unclassified' AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation>=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation>=NEW.expected_reconciliation_generation) OR "
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "OLD.phase!=NEW.phase AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "((NEW.phase='active' AND g.lifecycle_state='active') OR "
    "(NEW.phase='degraded' AND g.lifecycle_state='degraded'))))) "
    "THEN RAISE(ABORT,'provisioning authority mismatch') END; END";

static const gchar fixture_pre_selected_restore_replacement_update_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_restore_replacement_update_guard "
    "BEFORE UPDATE ON fact_graph_restore_replacements BEGIN "
    "SELECT CASE WHEN NEW.restore_operation_uuid IS NOT OLD.restore_operation_uuid "
    "OR NEW.replacement_uuid IS NOT OLD.replacement_uuid "
    "OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.graph_id IS NOT OLD.graph_id "
    "OR NEW.old_provisioning_uuid IS NOT OLD.old_provisioning_uuid "
    "OR NEW.store_uuid IS NOT OLD.store_uuid "
    "OR NEW.tenant_lifecycle_generation IS NOT OLD.tenant_lifecycle_generation "
    "OR NEW.tenant_reconciliation_generation IS NOT OLD.tenant_reconciliation_generation "
    "OR NEW.graph_lifecycle_generation IS NOT OLD.graph_lifecycle_generation "
    "OR NEW.graph_reconciliation_generation IS NOT OLD.graph_reconciliation_generation "
    "OR NEW.journal_revision IS NOT OLD.journal_revision "
    "OR NEW.companion_basename IS NOT OLD.companion_basename "
    "OR NEW.created_at IS NOT OLD.created_at OR NEW.updated_at<OLD.updated_at "
    "OR NEW.attempt<OLD.attempt OR NEW.attempt>OLD.attempt+1 "
    "OR (NEW.attempt!=OLD.attempt AND NEW.phase!=OLD.phase) "
    "OR NOT (NEW.phase=OLD.phase OR "
    "(OLD.phase='reserved' AND NEW.phase='companion_synced') OR "
    "(OLD.phase='companion_synced' AND NEW.phase='verified')) "
    "THEN RAISE(ABORT,'invalid restore replacement update') END; END;";

static const gchar fixture_pre_selected_fact_graph_provisioning_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_graph_provisioning ("
    "op_uuid TEXT PRIMARY KEY CHECK (typeof(op_uuid)='text' AND "
    "length(op_uuid)=36 AND substr(op_uuid,9,1)='-' AND "
    "substr(op_uuid,14,1)='-' AND substr(op_uuid,19,1)='-' AND "
    "substr(op_uuid,24,1)='-' AND substr(op_uuid,15,1)='7' AND "
    "substr(op_uuid,20,1) IN ('8','9','a','b') AND "
    "length(replace(op_uuid,'-',''))=32 AND "
    "op_uuid NOT GLOB '*[^0-9a-f-]*'),"
    "tenant_id TEXT NOT NULL,graph_id TEXT NOT NULL,"
    "store_uuid TEXT NOT NULL CHECK (typeof(store_uuid)='text' AND "
    "length(store_uuid)=36 AND substr(store_uuid,9,1)='-' AND "
    "substr(store_uuid,14,1)='-' AND substr(store_uuid,19,1)='-' AND "
    "substr(store_uuid,24,1)='-' AND length(replace(store_uuid,'-',''))=32 "
    "AND store_uuid NOT GLOB '*[^0-9a-f-]*'),"
    "stage_basename TEXT NOT NULL CHECK (typeof(stage_basename)='text' AND "
    "stage_basename='provision-' || op_uuid || '.sqlite'),"
    "expected_lifecycle_generation INTEGER NOT NULL CHECK "
    "(typeof(expected_lifecycle_generation)='integer' AND "
    "expected_lifecycle_generation BETWEEN 0 AND 9223372036854775807),"
    "expected_reconciliation_generation INTEGER NOT NULL CHECK "
    "(typeof(expected_reconciliation_generation)='integer' AND "
    "expected_reconciliation_generation BETWEEN 0 AND 9223372036854775807),"
    "phase TEXT NOT NULL CHECK (phase IN "
    "('reserved','staged','published','verified','active','degraded')) ,"
    "attempt INTEGER NOT NULL DEFAULT 0 CHECK (typeof(attempt)='integer' AND "
    "attempt BETWEEN 0 AND 9223372036854775807),"
    "created_at INTEGER NOT NULL CHECK (typeof(created_at)='integer' AND "
    "created_at BETWEEN 0 AND 9223372036854775807),"
    "updated_at INTEGER NOT NULL CHECK (typeof(updated_at)='integer' AND "
    "updated_at BETWEEN 0 AND 9223372036854775807),"
    "windows_operation_evidence_version INTEGER,"
    "windows_graph_volume_serial INTEGER,"
    "windows_graph_file_id BLOB,"
    "windows_artifact_volume_serial INTEGER,"
    "windows_artifact_file_id BLOB,"
    "darwin_operation_evidence BLOB,"
    "CHECK ((windows_operation_evidence_version IS NULL AND "
    "windows_graph_volume_serial IS NULL AND windows_graph_file_id IS NULL AND "
    "windows_artifact_volume_serial IS NULL AND windows_artifact_file_id IS NULL) OR "
    "(typeof(windows_operation_evidence_version)='integer' AND "
    "windows_operation_evidence_version BETWEEN 1 AND 9223372036854775807 AND "
    "typeof(windows_graph_volume_serial)='integer' AND "
    "windows_graph_volume_serial != 0 AND "
    "typeof(windows_graph_file_id)='blob' AND length(windows_graph_file_id)=16 AND "
    "typeof(windows_artifact_volume_serial)='integer' AND "
    "windows_artifact_volume_serial != 0 AND "
    "typeof(windows_artifact_file_id)='blob' AND "
    "length(windows_artifact_file_id)=16)),"
    "CHECK (darwin_operation_evidence IS NULL OR ("
    "typeof(darwin_operation_evidence)='blob' AND "
    "length(darwin_operation_evidence)=56)),"
    "CHECK (darwin_operation_evidence IS NULL OR "
    "windows_operation_evidence_version IS NULL),"
    "CHECK(updated_at>=created_at),"
    "UNIQUE(tenant_id,graph_id),UNIQUE(stage_basename),"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id)"
    ")";

static const gchar fixture_pre_selected_fact_graph_provisioning_insert_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_provisioning_insert_guard "
    "BEFORE INSERT ON fact_graph_provisioning BEGIN "
    "SELECT CASE WHEN NEW.darwin_operation_evidence IS NOT NULL "
    "THEN RAISE(ABORT,'Darwin provisioning evidence requires reservation') END; "
    "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM fact_graphs AS g "
    "WHERE g.tenant_id=NEW.tenant_id AND g.graph_id=NEW.graph_id AND "
    "g.store_uuid=NEW.store_uuid AND "
    "((NEW.phase IN ('reserved','staged','published','verified') AND "
    "g.lifecycle_state='provisioning' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation) OR "
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "((NEW.phase='active' AND g.lifecycle_state='active') OR "
    "(NEW.phase='degraded' AND g.lifecycle_state='degraded'))))) "
    "THEN RAISE(ABORT,'provisioning authority mismatch') END; END";

static const gchar fixture_pre_selected_fact_graph_provisioning_update_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_provisioning_update_guard "
    "BEFORE UPDATE ON fact_graph_provisioning BEGIN "
    "SELECT CASE WHEN NEW.updated_at<OLD.updated_at "
    "THEN RAISE(ABORT,'provisioning updated_at regression') END; "
    "SELECT CASE WHEN NEW.attempt<OLD.attempt OR NEW.attempt>OLD.attempt+1 "
    "OR (NEW.attempt!=OLD.attempt AND NEW.phase!=OLD.phase) "
    "THEN RAISE(ABORT,'invalid provisioning retry attempt') END; "
    "SELECT CASE WHEN NOT (NEW.phase=OLD.phase OR "
    "(OLD.phase='reserved' AND NEW.phase IN ('staged','degraded')) OR "
    "(OLD.phase='staged' AND NEW.phase IN ('published','degraded')) OR "
    "(OLD.phase='published' AND NEW.phase IN ('verified','degraded')) OR "
    "(OLD.phase='verified' AND NEW.phase IN ('active','degraded'))) "
    "THEN RAISE(ABORT,'illegal provisioning phase transition') END; "
    "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM fact_graphs AS g "
    "WHERE g.tenant_id=NEW.tenant_id AND g.graph_id=NEW.graph_id AND "
    "g.store_uuid=NEW.store_uuid AND "
    "((NEW.phase IN ('reserved','staged','published','verified') AND "
    "g.lifecycle_state='provisioning' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation) OR "
    /* Terminal records are historical evidence.  Their identity stays
     * immutable, but later normal graph transitions must not invalidate
     * completed provisioning.  A terminal phase transition itself remains
     * exact; only same-phase preservation uses this monotonic predicate. */
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "OLD.phase=NEW.phase AND g.lifecycle_state!='legacy_unclassified' AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation>=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation>=NEW.expected_reconciliation_generation) OR "
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "OLD.phase!=NEW.phase AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "((NEW.phase='active' AND g.lifecycle_state='active') OR "
    "(NEW.phase='degraded' AND g.lifecycle_state='degraded'))))) "
    "THEN RAISE(ABORT,'provisioning authority mismatch') END; END";

/* Exact released schema immediately before Darwin replacement evidence. */
static const gchar fixture_pre_darwin_evidence_restore_replacement_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_graph_restore_replacements ("
    "restore_operation_uuid TEXT PRIMARY KEY,"
    "replacement_uuid TEXT NOT NULL UNIQUE CHECK(typeof(replacement_uuid)='text' "
    "AND length(replacement_uuid)=36 AND replacement_uuid=lower(replacement_uuid) "
    "AND substr(replacement_uuid,15,1)='7' AND "
    "substr(replacement_uuid,20,1) GLOB '[89ab]' AND "
    "length(replace(replacement_uuid,'-',''))=32 AND "
    "replace(replacement_uuid,'-','') NOT GLOB '*[^0-9a-f]*' AND "
    "substr(replacement_uuid,9,1)='-' AND substr(replacement_uuid,14,1)='-' "
    "AND substr(replacement_uuid,19,1)='-' AND substr(replacement_uuid,24,1)='-'),"
    "tenant_id TEXT NOT NULL,graph_id TEXT NOT NULL,"
    "old_provisioning_uuid TEXT NOT NULL CHECK(old_provisioning_uuid!=replacement_uuid),"
    "store_uuid TEXT NOT NULL,"
    "tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),"
    "tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),"
    "graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),"
    "graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),"
    "journal_revision INTEGER NOT NULL CHECK(journal_revision>0),"
    "companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),"
    "phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','verified','selected_pending_cleanup')) ,"
    "attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt>=0),"
    "created_at INTEGER NOT NULL CHECK(created_at>=0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),"
    "UNIQUE(tenant_id,graph_id),UNIQUE(old_provisioning_uuid),"
    "FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));";

static const gchar fixture_pre_darwin_evidence_restore_replacement_update_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_restore_replacement_update_guard "
    "BEFORE UPDATE ON fact_graph_restore_replacements BEGIN "
    "SELECT CASE WHEN "
    "NEW.restore_operation_uuid IS NOT OLD.restore_operation_uuid "
    "OR NEW.replacement_uuid IS NOT OLD.replacement_uuid "
    "OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.graph_id IS NOT OLD.graph_id "
    "OR NEW.old_provisioning_uuid IS NOT OLD.old_provisioning_uuid "
    "OR NEW.store_uuid IS NOT OLD.store_uuid "
    "OR NEW.tenant_lifecycle_generation IS NOT OLD.tenant_lifecycle_generation "
    "OR NEW.tenant_reconciliation_generation IS NOT OLD.tenant_reconciliation_generation "
    "OR NEW.graph_lifecycle_generation IS NOT OLD.graph_lifecycle_generation "
    "OR NEW.graph_reconciliation_generation IS NOT OLD.graph_reconciliation_generation "
    "OR NEW.journal_revision IS NOT OLD.journal_revision "
    "OR NEW.companion_basename IS NOT OLD.companion_basename "
    "OR NEW.created_at IS NOT OLD.created_at OR NEW.updated_at<OLD.updated_at "
    "OR NEW.attempt<OLD.attempt OR NEW.attempt>OLD.attempt+1 "
    "OR (NEW.attempt!=OLD.attempt AND NEW.phase!=OLD.phase) "
    "OR NOT ((NEW.phase=OLD.phase AND OLD.phase!='selected_pending_cleanup') OR "
    "(OLD.phase='reserved' AND NEW.phase='companion_synced') OR "
    "(OLD.phase='companion_synced' AND NEW.phase='verified') OR "
    "(OLD.phase='companion_synced' AND NEW.phase='selected_pending_cleanup' "
    "AND EXISTS(SELECT 1 FROM fact_graph_provisioning AS p "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=NEW.restore_operation_uuid "
    "JOIN fact_offline_restore_graph_claims AS c ON "
    "c.operation_uuid=j.operation_uuid WHERE "
    "p.op_uuid=NEW.replacement_uuid AND p.phase='restore_selected' "
    "AND p.tenant_id=NEW.tenant_id AND p.graph_id=NEW.graph_id "
    "AND p.store_uuid=NEW.store_uuid "
    "AND c.tenant_id=NEW.tenant_id AND c.graph_id=NEW.graph_id "
    "AND j.revision>NEW.journal_revision "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=3' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'replacement_selected=1' || char(10))>0)) OR "
    "(OLD.phase='selected_pending_cleanup' AND NEW.phase='verified' "
    "AND EXISTS(SELECT 1 FROM fact_graph_provisioning AS p "
    "JOIN fact_graphs AS g ON g.tenant_id=p.tenant_id "
    "AND g.graph_id=p.graph_id "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=NEW.restore_operation_uuid "
    "JOIN fact_offline_restore_graph_claims AS c ON "
    "c.operation_uuid=j.operation_uuid WHERE "
    "p.op_uuid=NEW.replacement_uuid AND p.phase='active' "
    "AND p.tenant_id=NEW.tenant_id AND p.graph_id=NEW.graph_id "
    "AND p.store_uuid=NEW.store_uuid "
    "AND g.store_uuid=NEW.store_uuid AND g.lifecycle_state='active' "
    "AND NEW.graph_lifecycle_generation<9223372036854775807 "
    "AND g.lifecycle_generation=NEW.graph_lifecycle_generation+1 "
    "AND g.reconciliation_generation=NEW.graph_reconciliation_generation "
    "AND c.tenant_id=NEW.tenant_id AND c.graph_id=NEW.graph_id "
    "AND j.revision>NEW.journal_revision "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=4' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'policy_published=1' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'lifecycle_handoff=0' || char(10))>0))) "
    "THEN RAISE(ABORT,'invalid restore replacement update') END; END;";

static const gchar fixture_pre_darwin_replacement_fact_graph_provisioning_insert_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_provisioning_insert_guard "
    "BEFORE INSERT ON fact_graph_provisioning BEGIN "
    "SELECT CASE WHEN NEW.darwin_operation_evidence IS NOT NULL "
    "THEN RAISE(ABORT,'Darwin provisioning evidence requires reservation') END; "
    "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM fact_graphs AS g "
    "WHERE g.tenant_id=NEW.tenant_id AND g.graph_id=NEW.graph_id AND "
    "g.store_uuid=NEW.store_uuid AND "
    "((NEW.phase IN ('reserved','staged','published','verified') AND "
    "g.lifecycle_state='provisioning' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation) OR "
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "((NEW.phase='active' AND g.lifecycle_state='active') OR "
    "(NEW.phase='degraded' AND g.lifecycle_state='degraded'))) OR "
    "(NEW.phase='restore_selected' AND g.lifecycle_state='sealed' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "EXISTS(SELECT 1 FROM fact_graph_restore_replacements AS r "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=r.restore_operation_uuid "
    "JOIN fact_offline_restore_graph_claims AS c ON "
    "c.operation_uuid=j.operation_uuid "
    "JOIN tenants AS t ON t.tenant_id=r.tenant_id WHERE "
    "r.replacement_uuid=NEW.op_uuid AND r.tenant_id=NEW.tenant_id "
    "AND r.graph_id=NEW.graph_id AND r.store_uuid=NEW.store_uuid "
    "AND r.phase='companion_synced' "
    "AND r.graph_lifecycle_generation=NEW.expected_lifecycle_generation "
    "AND r.graph_reconciliation_generation=NEW.expected_reconciliation_generation "
    "AND t.lifecycle_state='sealed' "
    "AND t.lifecycle_generation=r.tenant_lifecycle_generation "
    "AND t.reconciliation_generation=r.tenant_reconciliation_generation "
    "AND c.tenant_id=NEW.tenant_id AND c.graph_id=NEW.graph_id "
    "AND j.scope='graph' AND j.tenant_id=NEW.tenant_id "
    "AND j.selected_graph_id=NEW.graph_id "
    "AND j.revision>r.journal_revision "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=3' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'replacement_selected=1' || char(10))>0)) OR "
    "(NEW.phase='restore_selected' AND NEW.attempt=0 AND "
    "g.lifecycle_state='sealed' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "EXISTS(SELECT 1 FROM fact_tenant_restore_replacements AS r "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=r.restore_operation_uuid "
    "JOIN fact_offline_restore_tenant_claims AS c ON "
    "c.operation_uuid=j.operation_uuid AND c.tenant_id=r.tenant_id "
    "JOIN tenants AS t ON t.tenant_id=r.tenant_id WHERE "
    "r.replacement_uuid=NEW.op_uuid AND r.tenant_id=NEW.tenant_id "
    "AND r.graph_id=NEW.graph_id AND r.store_uuid=NEW.store_uuid "
    "AND r.phase='companion_synced' "
    "AND r.graph_lifecycle_generation=NEW.expected_lifecycle_generation "
    "AND r.graph_reconciliation_generation=NEW.expected_reconciliation_generation "
    "AND t.lifecycle_state='sealed' AND t.sealed=1 "
    "AND t.lifecycle_generation=r.tenant_lifecycle_generation "
    "AND t.reconciliation_generation=r.tenant_reconciliation_generation "
    "AND j.scope='tenant' AND j.tenant_id=NEW.tenant_id "
    "AND j.revision=r.journal_revision+1 "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=7' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'replacement_selected=1' || char(10))>0)))) "
    "THEN RAISE(ABORT,'provisioning authority mismatch') END; END";

/* Exact shipped tenant replacement shapes immediately before Darwin
 * replacement evidence; every one is paired with the immutable update guard. */
static const gchar fixture_pre_companion_tenant_restore_replacement_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_tenant_restore_replacements ("
    "restore_operation_uuid TEXT NOT NULL,tenant_id TEXT NOT NULL,"
    "graph_id TEXT NOT NULL,replacement_uuid TEXT NOT NULL UNIQUE,"
    "old_provisioning_uuid TEXT NOT NULL,store_uuid TEXT NOT NULL,"
    "tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),"
    "tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),"
    "graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),"
    "graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),"
    "journal_revision INTEGER NOT NULL CHECK(journal_revision>0),"
    "companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),"
    "phase TEXT NOT NULL CHECK(phase='reserved'),"
    "created_at INTEGER NOT NULL CHECK(created_at>=0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),"
    "PRIMARY KEY(restore_operation_uuid,graph_id),"
    "CHECK(old_provisioning_uuid!=replacement_uuid),"
    "FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));";

static const gchar fixture_pre_selected_tenant_restore_replacement_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_tenant_restore_replacements ("
    "restore_operation_uuid TEXT NOT NULL,tenant_id TEXT NOT NULL,"
    "graph_id TEXT NOT NULL,replacement_uuid TEXT NOT NULL UNIQUE,"
    "old_provisioning_uuid TEXT NOT NULL,store_uuid TEXT NOT NULL,"
    "tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),"
    "tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),"
    "graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),"
    "graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),"
    "journal_revision INTEGER NOT NULL CHECK(journal_revision>0),"
    "companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),"
    "phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced')),"
    "created_at INTEGER NOT NULL CHECK(created_at>=0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),"
    "PRIMARY KEY(restore_operation_uuid,graph_id),"
    "CHECK(old_provisioning_uuid!=replacement_uuid),"
    "FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));";

static const gchar fixture_pre_verified_tenant_restore_replacement_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_tenant_restore_replacements ("
    "restore_operation_uuid TEXT NOT NULL,tenant_id TEXT NOT NULL,"
    "graph_id TEXT NOT NULL,replacement_uuid TEXT NOT NULL UNIQUE,"
    "old_provisioning_uuid TEXT NOT NULL,store_uuid TEXT NOT NULL,"
    "tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),"
    "tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),"
    "graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),"
    "graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),"
    "journal_revision INTEGER NOT NULL CHECK(journal_revision>0),"
    "companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),"
    "phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','selected_pending_cleanup')),"
    "created_at INTEGER NOT NULL CHECK(created_at>=0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),"
    "PRIMARY KEY(restore_operation_uuid,graph_id),"
    "CHECK(old_provisioning_uuid!=replacement_uuid),"
    "FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));";

static const gchar fixture_pre_darwin_evidence_tenant_restore_replacement_table_sql[] =
    "CREATE TABLE IF NOT EXISTS fact_tenant_restore_replacements ("
    "restore_operation_uuid TEXT NOT NULL,tenant_id TEXT NOT NULL,"
    "graph_id TEXT NOT NULL,replacement_uuid TEXT NOT NULL UNIQUE,"
    "old_provisioning_uuid TEXT NOT NULL,store_uuid TEXT NOT NULL,"
    "tenant_lifecycle_generation INTEGER NOT NULL CHECK(tenant_lifecycle_generation>0),"
    "tenant_reconciliation_generation INTEGER NOT NULL CHECK(tenant_reconciliation_generation>0),"
    "graph_lifecycle_generation INTEGER NOT NULL CHECK(graph_lifecycle_generation>0),"
    "graph_reconciliation_generation INTEGER NOT NULL CHECK(graph_reconciliation_generation>=0),"
    "journal_revision INTEGER NOT NULL CHECK(journal_revision>0),"
    "companion_basename TEXT NOT NULL CHECK(companion_basename='provision-' || replacement_uuid || '.sqlite'),"
    "phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','selected_pending_cleanup','verified')) ,"
    "created_at INTEGER NOT NULL CHECK(created_at>=0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at),"
    "PRIMARY KEY(restore_operation_uuid,graph_id),"
    "CHECK(old_provisioning_uuid!=replacement_uuid),"
    "FOREIGN KEY(restore_operation_uuid) REFERENCES fact_offline_restore_journals(operation_uuid) ON DELETE RESTRICT,"
    "FOREIGN KEY(tenant_id,graph_id) REFERENCES fact_graphs(tenant_id,graph_id));";

static const gchar fixture_pre_darwin_evidence_tenant_restore_replacement_update_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_tenant_restore_replacement_update_guard "
    "BEFORE UPDATE ON fact_tenant_restore_replacements BEGIN "
    "SELECT RAISE(ABORT,'tenant restore replacement is immutable'); END;";

static const gchar fixture_pre_darwin_tenant_replacement_fact_graph_provisioning_insert_guard_sql[] =
    "CREATE TRIGGER IF NOT EXISTS fact_graph_provisioning_insert_guard "
    "BEFORE INSERT ON fact_graph_provisioning BEGIN "
    "SELECT CASE WHEN NEW.darwin_operation_evidence IS NOT NULL AND NOT "
    "(NEW.phase='restore_selected' AND EXISTS(SELECT 1 FROM "
    "fact_graph_restore_replacements AS e WHERE "
    "e.replacement_uuid=NEW.op_uuid AND e.tenant_id=NEW.tenant_id "
    "AND e.graph_id=NEW.graph_id)) "
    "THEN RAISE(ABORT,'Darwin provisioning evidence requires reservation') END; "
    "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM fact_graphs AS g "
    "WHERE g.tenant_id=NEW.tenant_id AND g.graph_id=NEW.graph_id AND "
    "g.store_uuid=NEW.store_uuid AND "
    "((NEW.phase IN ('reserved','staged','published','verified') AND "
    "g.lifecycle_state='provisioning' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation) OR "
    "((NEW.phase='active' OR NEW.phase='degraded') AND "
    "NEW.expected_lifecycle_generation<9223372036854775807 AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation+1 AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "((NEW.phase='active' AND g.lifecycle_state='active') OR "
    "(NEW.phase='degraded' AND g.lifecycle_state='degraded'))) OR "
    "(NEW.phase='restore_selected' AND g.lifecycle_state='sealed' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "EXISTS(SELECT 1 FROM fact_graph_restore_replacements AS r "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=r.restore_operation_uuid "
    "JOIN fact_offline_restore_graph_claims AS c ON "
    "c.operation_uuid=j.operation_uuid "
    "JOIN tenants AS t ON t.tenant_id=r.tenant_id WHERE "
    "r.replacement_uuid=NEW.op_uuid AND r.tenant_id=NEW.tenant_id "
    "AND r.graph_id=NEW.graph_id AND r.store_uuid=NEW.store_uuid "
    "AND r.phase='companion_synced' "
    "AND r.graph_lifecycle_generation=NEW.expected_lifecycle_generation "
    "AND r.graph_reconciliation_generation=NEW.expected_reconciliation_generation "
    "AND t.lifecycle_state='sealed' "
    "AND t.lifecycle_generation=r.tenant_lifecycle_generation "
    "AND t.reconciliation_generation=r.tenant_reconciliation_generation "
    "AND c.tenant_id=NEW.tenant_id AND c.graph_id=NEW.graph_id "
    "AND j.scope='graph' AND j.tenant_id=NEW.tenant_id "
    "AND j.selected_graph_id=NEW.graph_id "
    "AND j.revision>r.journal_revision "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=3' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'replacement_selected=1' || char(10))>0)) OR "
    "(NEW.phase='restore_selected' AND NEW.attempt=0 AND "
    "g.lifecycle_state='sealed' AND "
    "g.lifecycle_generation=NEW.expected_lifecycle_generation AND "
    "g.reconciliation_generation=NEW.expected_reconciliation_generation AND "
    "EXISTS(SELECT 1 FROM fact_tenant_restore_replacements AS r "
    "JOIN fact_offline_restore_journals AS j ON "
    "j.operation_uuid=r.restore_operation_uuid "
    "JOIN fact_offline_restore_tenant_claims AS c ON "
    "c.operation_uuid=j.operation_uuid AND c.tenant_id=r.tenant_id "
    "JOIN tenants AS t ON t.tenant_id=r.tenant_id WHERE "
    "r.replacement_uuid=NEW.op_uuid AND r.tenant_id=NEW.tenant_id "
    "AND r.graph_id=NEW.graph_id AND r.store_uuid=NEW.store_uuid "
    "AND r.phase='companion_synced' "
    "AND r.graph_lifecycle_generation=NEW.expected_lifecycle_generation "
    "AND r.graph_reconciliation_generation=NEW.expected_reconciliation_generation "
    "AND t.lifecycle_state='sealed' AND t.sealed=1 "
    "AND t.lifecycle_generation=r.tenant_lifecycle_generation "
    "AND t.reconciliation_generation=r.tenant_reconciliation_generation "
    "AND j.scope='tenant' AND j.tenant_id=NEW.tenant_id "
    "AND j.revision=r.journal_revision+1 "
    "AND instr(CAST(j.journal_blob AS TEXT),'version=7' || char(10))>0 "
    "AND instr(CAST(j.journal_blob AS TEXT),"
    "'replacement_selected=1' || char(10))>0)))) "
    "THEN RAISE(ABORT,'provisioning authority mismatch') END; END";


static gboolean
pragma_integer_equals (sqlite3 *db, const gchar *sql, gint expected)
{
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2 (db, sql, -1, &stmt, NULL) != SQLITE_OK)
    return FALSE;
  int step = sqlite3_step (stmt);
  gboolean matches = step == SQLITE_ROW
      && sqlite3_column_type (stmt, 0) == SQLITE_INTEGER
      && sqlite3_column_int (stmt, 0) == expected;
  sqlite3_finalize (stmt);
  return matches;
}

static gint
check_store_creates_authority_schema (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 10;
  sqlite3 *db = wyl_policy_store_get_db (store);
  if (!pragma_integer_equals (db, "PRAGMA foreign_keys;", 1))
    return 101;
  if (!pragma_integer_equals (db, "PRAGMA synchronous;", 2))
    return 102;
#ifdef __APPLE__
  if (!pragma_integer_equals (db, "PRAGMA fullfsync;", 1))
    return 103;
  if (!pragma_integer_equals (db, "PRAGMA checkpoint_fullfsync;", 1))
    return 104;
#endif
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 11;

  for (gsize i = 0; i < wyl_policy_store_required_table_count (); i++) {
    gboolean exists = FALSE;
    const gchar *table = wyl_policy_store_required_table_name (i);
    if (wyl_policy_store_table_exists (store, table, &exists) != WYRELOG_E_OK)
      return 12;
    if (!exists)
      return 13;
  }
  if (wyl_policy_store_required_table_name
        (wyl_policy_store_required_table_count ()) != NULL)
    return 14;

  return 0;
}

static gint
check_restore_replacement_schema_closure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9600;
  sqlite3 *db = wyl_policy_store_get_db (store);
  if (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_restore_replacement_delete_guard;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 9601;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
    return 9602;
  g_clear_pointer (&store, wyl_policy_store_close);
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9603;
  db = wyl_policy_store_get_db (store);
  if (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_restore_replacement_delete_guard;"
      "CREATE TRIGGER fact_graph_restore_replacement_delete_guard "
      "BEFORE DELETE ON fact_graph_restore_replacements BEGIN SELECT 1; END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 9604;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
    return 9605;
  return 0;
}

static gint
check_restore_replacement_zero_reconciliation_migration (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9610;
  sqlite3 *db = wyl_policy_store_get_db (store);
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2 (db, "SELECT sql FROM sqlite_schema WHERE "
      "(type='table' AND name='fact_graph_restore_replacements') OR "
      "(type='trigger' AND tbl_name='fact_graph_restore_replacements') "
      "ORDER BY type,name;", -1, &stmt, NULL) != SQLITE_OK)
    return 9611;
  g_autoptr (GPtrArray) sql = g_ptr_array_new_with_free_func (g_free);
  int step;
  while ((step = sqlite3_step (stmt)) == SQLITE_ROW)
    g_ptr_array_add (sql, g_strdup ((const gchar *) sqlite3_column_text
          (stmt, 0)));
  sqlite3_finalize (stmt);
  if (step != SQLITE_DONE || sql->len != 4)
    return 9612;
  /* Derive the released >0 predecessor from the pre-Darwin >=0 table. */
  const gchar *current =
      fixture_pre_darwin_evidence_restore_replacement_table_sql;
  const gchar *needle = "graph_reconciliation_generation>=0";
  const gchar *at = strstr (current, needle);
  if (at == NULL)
    return 9613;
  g_autofree gchar *prefix = g_strndup (current, at - current);
  g_autofree gchar *predecessor = g_strconcat (prefix,
          "graph_reconciliation_generation>0", at + strlen (needle), NULL);
  if (sqlite3_exec (db,
      "DROP TABLE fact_graph_restore_replacements;", NULL, NULL,
      NULL) != SQLITE_OK
      || sqlite3_exec (db, predecessor, NULL, NULL, NULL) != SQLITE_OK)
    return 9614;
  for (guint i = 1; i < sql->len; i++)
    if (sqlite3_exec (db, i == 3 ?
        fixture_restore_replacement_update_guard_pre_promotion_sql :
        i == 1 ? fixture_restore_replacement_delete_guard_sql :
        g_ptr_array_index (sql, i), NULL, NULL,
        NULL) != SQLITE_OK)
      return 9615;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9616;
  return 0;
}

static gint
check_store_reads_fact_logical_operation_status (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 270;

  const WylPolicyFactLogicalQuotaOperation operation = {
    .tenant_id = "__wr_default",
    .graph_id = "graph-status",
    .batch_id = "batch-status",
    .request_id = "request-status",
    .payload_digest =
        "0000000000000000000000000000000000000000000000000000000000000000",
  };
  WylPolicyFactLogicalOperationStatus status = { 0 };
  if (wyl_policy_store_reserve_fact_logical_quota (store, &operation, 3, 12,
      &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_PENDING
      || status.requested_rows != 3 || status.requested_bytes != 12)
    return 271;

  status = (WylPolicyFactLogicalOperationStatus) { 0 };
  if (wyl_policy_store_get_fact_logical_quota_operation_status (store,
      &operation, &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_PENDING
      || status.requested_rows != 3 || status.requested_bytes != 12)
    return 272;

  WylPolicyFactLogicalQuotaOperation wrong_identity = operation;
  wrong_identity.batch_id = "other-batch";
  status = (WylPolicyFactLogicalOperationStatus) {
    .state = WYL_POLICY_FACT_LOGICAL_OPERATION_SETTLED,
    .requested_rows = 99,
    .requested_bytes = 99,
  };
  if (wyl_policy_store_get_fact_logical_quota_operation_status (store,
      &wrong_identity, &status) != WYRELOG_E_CONFLICT
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_PENDING
      || status.requested_rows != 0 || status.requested_bytes != 0)
    return 273;

  if (wyl_policy_store_settle_fact_logical_quota (store, &operation, 3, -1,
      &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_RECONCILING)
    return 274;
  status = (WylPolicyFactLogicalOperationStatus) { 0 };
  if (wyl_policy_store_get_fact_logical_quota_operation_status (store,
      &operation, &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_RECONCILING
      || status.applied_rows != 3 || status.applied_bytes != -1)
    return 275;

  if (wyl_policy_store_settle_fact_logical_quota (store, &operation, 3, 12,
      &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_SETTLED)
    return 276;
  status = (WylPolicyFactLogicalOperationStatus) { 0 };
  if (wyl_policy_store_get_fact_logical_quota_operation_status (store,
      &operation, &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_SETTLED
      || status.applied_rows != 3 || status.applied_bytes != 12)
    return 277;

  WylPolicyFactLogicalQuotaOperation cancelled = operation;
  cancelled.request_id = "request-cancelled";
  if (wyl_policy_store_reserve_fact_logical_quota (store, &cancelled, 1, 4,
      &status) != WYRELOG_E_OK
      || wyl_policy_store_cancel_fact_logical_quota (store, &cancelled, TRUE,
      &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_CANCELLED)
    return 278;
  status = (WylPolicyFactLogicalOperationStatus) { 0 };
  if (wyl_policy_store_get_fact_logical_quota_operation_status (store,
      &cancelled, &status) != WYRELOG_E_OK
      || status.state != WYL_POLICY_FACT_LOGICAL_OPERATION_CANCELLED)
    return 279;

  WylPolicyFactLogicalQuotaOperation unknown = operation;
  unknown.request_id = "request-unknown";
  if (wyl_policy_store_get_fact_logical_quota_operation_status (store,
      &unknown, &status) != WYRELOG_E_NOT_FOUND)
    return 280;
  return 0;
}

static gint
check_template_schema_creates_state_tables (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_autofree gchar *schema = NULL;
  gsize schema_len = 0;
  g_autoptr (GError) error = NULL;
  char *errmsg = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 20;
  if (!g_file_get_contents (WYL_TEST_SQLITE_SCHEMA_PATH, &schema,
      &schema_len, &error))
    return 21;
  if (sqlite3_exec (wyl_policy_store_get_db (store), schema, NULL, NULL,
      &errmsg) != SQLITE_OK) {
    sqlite3_free (errmsg);
    return 22;
  }

  for (gsize i = 0; i < wyl_policy_store_required_table_count (); i++) {
    gboolean exists = FALSE;
    const gchar *table = wyl_policy_store_required_table_name (i);
    if (wyl_policy_store_table_exists (store, table, &exists) != WYRELOG_E_OK)
      return 23;
    if (!exists)
      return 24;
  }
  return 0;
}

static gint
check_store_rejects_invalid_args (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 30;
  gboolean exists = FALSE;
  if (wyl_policy_store_create_schema (NULL) != WYRELOG_E_INVALID)
    return 31;
  if (wyl_policy_store_table_exists (NULL, "roles", &exists)
      != WYRELOG_E_INVALID)
    return 32;
  if (wyl_policy_store_table_exists (store, NULL, &exists)
      != WYRELOG_E_INVALID)
    return 33;
  if (wyl_policy_store_table_exists (store, "roles", NULL)
      != WYRELOG_E_INVALID)
    return 34;
  if (wyl_policy_store_set_deployment_mode (NULL, "production")
      != WYRELOG_E_INVALID)
    return 35;
  if (wyl_policy_store_set_deployment_mode (store, NULL) != WYRELOG_E_INVALID)
    return 36;
  if (wyl_policy_store_get_deployment_mode (NULL, NULL) != WYRELOG_E_INVALID)
    return 37;
  if (wyl_policy_store_get_deployment_mode (store, NULL)
      != WYRELOG_E_INVALID)
    return 38;
  if (wyl_policy_store_apply_permission_state_transition (NULL, "user",
      "perm", "scope", "grant", NULL) != WYRELOG_E_INVALID)
    return 39;
  if (wyl_policy_store_apply_permission_state_transition (store, NULL,
      "perm", "scope", "grant", NULL) != WYRELOG_E_INVALID)
    return 56;
  if (wyl_policy_store_apply_permission_state_transition (store, "user",
      NULL, "scope", "grant", NULL) != WYRELOG_E_INVALID)
    return 57;
  if (wyl_policy_store_apply_permission_state_transition (store, "user",
      "perm", NULL, "grant", NULL) != WYRELOG_E_INVALID)
    return 62;
  if (wyl_policy_store_apply_permission_state_transition (store, "user",
      "perm", "scope", NULL, NULL) != WYRELOG_E_INVALID)
    return 63;
  if (wyl_policy_store_apply_permission_state_transition (store, "user",
      "perm", "scope", "bogus", NULL) != WYRELOG_E_INVALID)
    return 64;
  return 0;
}

static gint
check_store_gets_default_deployment_mode (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_autofree gchar *mode = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 40;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 41;
  if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
    return 42;
  if (g_strcmp0 (mode, "production") != 0)
    return 43;
  return 0;
}

typedef struct
{
  guint count;
  gboolean saw_default;
  gboolean saw_tenant_a;
  gboolean tenant_a_sealed;
} TenantIterProbe;

static wyrelog_error_t
tenant_iter_probe_cb (const gchar *tenant_id, gboolean sealed,
    gpointer user_data)
{
  TenantIterProbe *probe = user_data;
  probe->count++;
  if (g_strcmp0 (tenant_id, "__wr_default") == 0)
    probe->saw_default = TRUE;
  if (g_strcmp0 (tenant_id, "tenant-a") == 0) {
    probe->saw_tenant_a = TRUE;
    probe->tenant_a_sealed = sealed;
  }
  return WYRELOG_E_OK;
}

static gint
check_tenant_seal_capacity (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean changed = FALSE;
  g_autofree gchar *path = NULL;
  gint fd = g_file_open_tmp ("tenant-owner-1339-XXXXXX", &path, NULL);
  g_assert_cmpint (fd, >=, 0);
  g_close (fd, NULL);
  g_assert_cmpint (wyl_policy_store_open (path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  register_test_human (store, "alice");
  register_test_human (store, "bob");
  register_test_human (store, "charlie");
  g_assert_cmpint (wyl_policy_store_create_tenant (store, "capacity-test",
      "alice", &changed), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_assert_true (pragma_integer_equals (db,
      "SELECT sealed_by_capacity IS NULL FROM tenants WHERE tenant_id='capacity-test'", 1));
  g_assert_cmpint (wyl_policy_store_set_tenant_sealed (store,
      "capacity-test", TRUE), ==, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (db,
      "SELECT sealed_by_capacity='system_admin' FROM tenants WHERE tenant_id='capacity-test'", 1));
  g_assert_cmpint (wyl_policy_store_set_tenant_sealed (store,
      "capacity-test", FALSE), ==, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (db,
      "SELECT sealed_by_capacity IS NULL FROM tenants WHERE tenant_id='capacity-test'", 1));
  gboolean transferred = FALSE;
  gchar request[WYL_REQUEST_ID_STRING_BUF];
  g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
  /* The HTTP correlation id may equal the durable transfer id. Its
   * authorization decision is not a competing mutation receipt. */
  gboolean audit_inserted = FALSE;
  g_assert_cmpint (wyl_policy_store_append_audit_event_full (store,
      "01890f47-3c4b-7cc2-b8c4-dc0c0c073133", 1, "alice",
      "wr.tenant.manage", "__wr_default", NULL, NULL, request,
      WYL_DECISION_DENY, &audit_inserted), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store,
      "capacity-test", "alice", "bob", request, FALSE, &transferred), ==, WYRELOG_E_OK);
  g_autofree gchar *first_request = g_strdup (request);
  g_assert_true (transferred);
  g_assert_cmpint (wyl_policy_store_commit_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store,
      "capacity-test", "alice", "bob", request, FALSE, &transferred), ==, WYRELOG_E_OK);
  g_assert_true (transferred);
  g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store,
      "capacity-test", "alice", "charlie", request, FALSE, &transferred), ==, WYRELOG_E_CONFLICT);
  g_assert_cmpint (wyl_policy_store_commit_mutation (store), ==, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (db,
      "SELECT count(*) FROM tenant_ownership_events WHERE applied=1", 1));
  g_assert_true (pragma_integer_equals (db,
      "SELECT owner_subject_id='bob' FROM tenants WHERE tenant_id='capacity-test'", 1));
  /* A real lifecycle mutation using that id still conflicts. */
  g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_append_audit_event_full (store,
      "01890f47-3c4b-7cc2-b8c4-dc0c0c073134", 1, "bob",
      "tenant_unseal", "capacity-test", NULL, NULL, request,
      WYL_DECISION_ALLOW, &audit_inserted), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store, "capacity-test",
      "bob", "charlie", request, FALSE, &transferred), ==, WYRELOG_E_CONFLICT);
  wyl_policy_store_rollback_mutation (store);
  static const gchar *faults[] = {
    "CREATE TEMP TRIGGER transfer_fault BEFORE UPDATE OF owner_subject_id ON tenants BEGIN SELECT RAISE(ABORT,'fault'); END",
    "CREATE TEMP TRIGGER transfer_fault AFTER INSERT ON tenant_ownership_events BEGIN SELECT RAISE(ABORT,'fault'); END",
    "CREATE TEMP TRIGGER transfer_fault BEFORE INSERT ON audit_events WHEN NEW.action='tenant_transfer_owner' BEGIN SELECT RAISE(ABORT,'fault'); END",
    "CREATE TEMP TRIGGER transfer_fault BEFORE INSERT ON audit_intentions WHEN NEW.action='tenant_transfer_owner' BEGIN SELECT RAISE(ABORT,'fault'); END",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (faults); i++) {
    g_assert_cmpint (sqlite3_exec (db, faults[i], NULL, NULL, NULL), ==, SQLITE_OK);
    g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store,
        "capacity-test", "bob", "charlie", request, FALSE, &transferred), !=, WYRELOG_E_OK);
    wyl_policy_store_rollback_mutation (store);
    g_assert_cmpint (sqlite3_exec (db, "DROP TRIGGER transfer_fault", NULL, NULL, NULL), ==, SQLITE_OK);
    g_assert_true (pragma_integer_equals (db,
        "SELECT owner_subject_id='bob' FROM tenants WHERE tenant_id='capacity-test'", 1));
    g_assert_true (pragma_integer_equals (db, "SELECT count(*) FROM tenant_ownership_events", 1));
    g_assert_true (pragma_integer_equals (db, "SELECT count(*) FROM audit_events WHERE action='tenant_transfer_owner'", 1));
  }
  /* Completed receipts cannot be rewritten or removed. */
  g_assert_cmpint (sqlite3_exec (db, "UPDATE tenant_ownership_events SET new_owner='charlie'", NULL, NULL, NULL), !=, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, "DELETE FROM tenant_ownership_events", NULL, NULL, NULL), !=, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, "DROP TRIGGER tenant_owner_update_guard", NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "CREATE TRIGGER tenant_owner_update_guard BEFORE UPDATE ON tenants WHEN NEW.owner_subject_id IS NOT OLD.owner_subject_id BEGIN SELECT CASE WHEN NOT (OLD.owner_subject_id='' AND (typeof(NEW.owner_subject_id)='text' AND length(NEW.owner_subject_id) BETWEEN 1 AND 128 AND NEW.owner_subject_id NOT GLOB '*[^A-Za-z0-9._:-]*' AND NEW.owner_subject_id NOT IN ('.','..') AND ((NEW.tenant_id='__wr_default' AND NEW.owner_subject_id='wr.system') OR (NEW.tenant_id<>'__wr_default' AND substr(NEW.owner_subject_id,1,3)<>'wr.' AND substr(NEW.owner_subject_id,1,4)<>'svc:')))) THEN RAISE(ABORT,'tenant owner is immutable') END; END", NULL, NULL, NULL), ==, SQLITE_OK);
  /* A failed migration must leave the predecessor column layout intact. */
  g_assert_cmpint (wyl_policy_store_set_tenant_sealed (store, "capacity-test", TRUE), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER tenant_capacity_transition;"
      "DROP TRIGGER tenant_capacity_update_guard;"
      "ALTER TABLE tenants DROP COLUMN sealed_by_capacity;", NULL, NULL, NULL), ==, SQLITE_OK);
  wyl_policy_store_graph_authority_migration_fail_once (store,
      WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_AFTER_COLUMNS);
  g_assert_cmpint (wyl_policy_store_create_schema (store), !=, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (db,
      "SELECT count(*) FROM pragma_table_info('tenants') WHERE name='sealed_by_capacity'", 0));
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (db,
      "SELECT sealed_by_capacity='system_admin' FROM tenants WHERE tenant_id='capacity-test'", 1));
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (db,
      "SELECT count(*) FROM tenant_ownership_events", 1));
  g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store, "capacity-test",
      "bob", "charlie", request, FALSE, &transferred), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_commit_mutation (store), ==, WYRELOG_E_OK);

  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (wyl_policy_store_open (path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transfer_tenant_owner (store, "capacity-test",
      "alice", "bob", first_request, FALSE, &transferred), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_commit_mutation (store), ==, WYRELOG_E_OK);
  g_assert_true (pragma_integer_equals (wyl_policy_store_get_db (store),
      "SELECT owner_subject_id='charlie' AND sealed_by_capacity='system_admin' FROM tenants WHERE tenant_id='capacity-test'", 1));
  g_clear_pointer (&store, wyl_policy_store_close);
  g_remove (path);
  return 0;
}

static gint
check_store_manages_tenant_registry (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  gboolean exists = FALSE;
  gboolean active = FALSE;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 65;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 66;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_tenant_exists (store, "__wr_default", &exists)
      != WYRELOG_E_OK || !exists)
    return 67;
  if (wyl_policy_store_tenant_is_active (store, "__wr_default", &active)
      != WYRELOG_E_OK || !active)
    return 68;
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 69;
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || created)
    return 70;
  if (wyl_policy_store_set_tenant_sealed (store, "tenant-a", TRUE)
      != WYRELOG_E_OK)
    return 71;
  if (wyl_policy_store_tenant_is_active (store, "tenant-a", &active)
      != WYRELOG_E_OK || active)
    return 72;
  if (wyl_policy_store_set_tenant_sealed (store, "__wr_default", TRUE)
      != WYRELOG_E_POLICY)
    return 73;
  if (wyl_policy_store_create_tenant (store, "bad tenant",
      "tenant-owner", &created)
      != WYRELOG_E_INVALID)
    return 74;

  TenantIterProbe probe = { 0 };
  if (wyl_policy_store_foreach_tenant (store, tenant_iter_probe_cb, &probe)
      != WYRELOG_E_OK)
    return 75;
  if (probe.count != 2 || !probe.saw_default || !probe.saw_tenant_a ||
      !probe.tenant_a_sealed)
    return 76;
  return 0;
}

static gint
check_store_sets_deployment_mode (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_autofree gchar *mode = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 44;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 45;
  if (wyl_policy_store_set_deployment_mode (store, "development")
      != WYRELOG_E_OK)
    return 46;
  if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
    return 47;
  if (g_strcmp0 (mode, "development") != 0)
    return 48;

  g_clear_pointer (&mode, g_free);
  if (wyl_policy_store_set_deployment_mode (store, "demo") != WYRELOG_E_OK)
    return 49;
  if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
    return 50;
  if (g_strcmp0 (mode, "demo") != 0)
    return 51;
  const gchar *bad_modes[] = { "test", "", " demo", "DEMO" };
  for (gsize i = 0; i < G_N_ELEMENTS (bad_modes); i++) {
    if (wyl_policy_store_set_deployment_mode (store, bad_modes[i])
        != WYRELOG_E_POLICY)
      return 52;
  }
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "UPDATE wyrelog_config SET config_value = 'test' "
      "WHERE config_key = 'deployment_mode';", NULL, NULL, NULL)
      == SQLITE_OK)
    return 53;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 54;
  g_clear_pointer (&mode, g_free);
  if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
    return 55;
  if (g_strcmp0 (mode, "demo") != 0)
    return 56;
  return 0;
}

static gint
check_handle_owns_policy_store (void)
{
  g_autoptr (WylHandle) handle = NULL;

  if (wyl_init (NULL, &handle) != WYRELOG_E_OK)
    return 30;
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  if (store == NULL)
    return 31;
  if (wyl_policy_store_get_db (store) == NULL)
    return 32;

  gboolean exists = FALSE;
  if (wyl_policy_store_table_exists (store, "role_permissions", &exists)
      != WYRELOG_E_OK)
    return 33;
  if (!exists)
    return 34;
  return 0;
}

static gboolean
write_policy_key (const gchar *path, guint8 seed)
{
  guint8 key[32];
  for (gsize i = 0; i < sizeof key; i++)
    key[i] = (guint8) (seed + i);
  return g_file_set_contents (path, (const gchar *) key, sizeof key, NULL);
}

static wyrelog_error_t
open_encrypted_policy_store (const gchar *store_path, const gchar *key_path,
    wyl_policy_store_t **out_store)
{
  wyl_keyprovider_file_t *keyprovider = wyl_keyprovider_file_new (key_path);
  if (keyprovider == NULL)
    return WYRELOG_E_IO;
  wyl_policy_store_open_options_t opts = {
    .path = store_path,
    .keyprovider_vtable = wyl_keyprovider_file_get_vtable (),
    .keyprovider_state = keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  return wyl_policy_store_open_with_options (&opts, out_store);
}

static wyrelog_error_t
rotate_encrypted_policy_store (const gchar *store_path,
    const gchar *old_key_path, const gchar *new_key_path)
{
  wyl_keyprovider_file_t *old_keyprovider =
      wyl_keyprovider_file_new (old_key_path);
  if (old_keyprovider == NULL)
    return WYRELOG_E_IO;
  wyl_keyprovider_file_t *new_keyprovider =
      wyl_keyprovider_file_new (new_key_path);
  if (new_keyprovider == NULL) {
    wyl_keyprovider_file_free (old_keyprovider);
    return WYRELOG_E_IO;
  }
  const wyl_keyprovider_vtable_t *vt = wyl_keyprovider_file_get_vtable ();
  wyl_policy_store_open_options_t old_opts = {
    .keyprovider_vtable = vt,
    .keyprovider_state = old_keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  wyl_policy_store_open_options_t new_opts = {
    .keyprovider_vtable = vt,
    .keyprovider_state = new_keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  return wyl_policy_store_rotate_keyprovider (store_path, &old_opts, &new_opts);
}

static wyrelog_error_t
failing_keyprovider_probe (gpointer self)
{
  (void) self;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
failing_keyprovider_derive (gpointer self, const gchar *label, guint8 *out_key,
    gsize out_len)
{
  (void) self;
  (void) label;
  (void) out_key;
  (void) out_len;
  return WYRELOG_E_INTERNAL;
}

static wyrelog_error_t
failing_keyprovider_seal (gpointer self, const guint8 *plaintext,
    gsize plaintext_len, wyl_sealed_blob_t *out_blob)
{
  (void) self;
  (void) plaintext;
  (void) plaintext_len;
  if (out_blob != NULL)
    *out_blob = (wyl_sealed_blob_t) {
      0
    };
  return WYRELOG_E_INTERNAL;
}

static wyrelog_error_t
failing_keyprovider_unseal (gpointer self, const wyl_sealed_blob_t *blob,
    guint8 *out, gsize capacity, gsize *written)
{
  (void) self;
  (void) blob;
  (void) out;
  (void) capacity;
  (void) written;
  return WYRELOG_E_INTERNAL;
}

static void
failing_keyprovider_wipe (gpointer self)
{
  (void) self;
}

static void
failing_keyprovider_clear_blob (gpointer self, wyl_sealed_blob_t *blob)
{
  (void) self;
  if (blob == NULL)
    return;
  g_free (blob->bytes);
  *blob = (wyl_sealed_blob_t) {
    0
  };
}

static const wyl_keyprovider_vtable_t failing_keyprovider_vtable = {
  .probe = failing_keyprovider_probe,
  .seal = failing_keyprovider_seal,
  .unseal = failing_keyprovider_unseal,
  .derive = failing_keyprovider_derive,
  .wipe = failing_keyprovider_wipe,
  .clear_sealed_blob = failing_keyprovider_clear_blob,
};

static wyrelog_error_t
rotate_encrypted_policy_store_to_failing_provider (const gchar *store_path,
    const gchar *old_key_path)
{
  wyl_keyprovider_file_t *old_keyprovider =
      wyl_keyprovider_file_new (old_key_path);
  if (old_keyprovider == NULL)
    return WYRELOG_E_IO;
  const guint8 failing_state = 0;
  wyl_policy_store_open_options_t old_opts = {
    .keyprovider_vtable = wyl_keyprovider_file_get_vtable (),
    .keyprovider_state = old_keyprovider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  wyl_policy_store_open_options_t new_opts = {
    .keyprovider_vtable = &failing_keyprovider_vtable,
    .keyprovider_state = (gpointer) & failing_state,
    .require_encrypted = TRUE,
  };
  return wyl_policy_store_rotate_keyprovider (store_path, &old_opts, &new_opts);
}

static gint
check_encrypted_policy_store_hardening_and_rotation (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *tmpdir = g_dir_make_tmp ("wyl-policy-enc-XXXXXX", &error);
  if (tmpdir == NULL)
    return 300;
  g_autofree gchar *store_path =
      g_build_filename (tmpdir, "policy.store", NULL);
  g_autofree gchar *old_key_path = g_build_filename (tmpdir, "old.key", NULL);
  g_autofree gchar *new_key_path = g_build_filename (tmpdir, "new.key", NULL);
  g_autofree gchar *wrong_key_path =
      g_build_filename (tmpdir, "wrong.key", NULL);
  if (!write_policy_key (old_key_path, 1)
      || !write_policy_key (new_key_path, 44)
      || !write_policy_key (wrong_key_path, 99))
    return 301;

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, old_key_path, &store)
        != WYRELOG_E_OK)
      return 302;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 303;
    if (wyl_policy_store_set_deployment_mode (store, "development")
        != WYRELOG_E_OK)
      return 304;
    char *sqlite_error = NULL;
    if (sqlite3_exec (wyl_policy_store_get_db (store),
        "INSERT INTO service_credential_cvk"
        " (slot,generation,envelope_format_version,provider_binding,"
        "sealed_cvk,created_at_us,updated_at_us)"
        " VALUES(1,1,1,zeroblob(32),x'010203',1,1);", NULL, NULL,
        &sqlite_error) != SQLITE_OK) {
      sqlite3_free (sqlite_error);
      return 333;
    }
  }

  g_autofree gchar *valid_bytes = NULL;
  gsize valid_len = 0;
  if (!g_file_get_contents (store_path, &valid_bytes, &valid_len, &error))
    return 305;
  if (valid_len < 96)
    return 306;
  if (memcmp (valid_bytes, "WYLPS", 5) != 0)
    return 307;
  if (((const guint8 *) valid_bytes)[5] != 1)
    return 308;
#ifndef G_OS_WIN32
  struct stat st;
  if (g_stat (store_path, &st) != 0)
    return 309;
  if ((st.st_mode & 0777) != 0600)
    return 310;
#endif

  g_autoptr (wyl_policy_store_t) wrong_store = NULL;
  if (open_encrypted_policy_store (store_path, wrong_key_path, &wrong_store)
      == WYRELOG_E_OK)
    return 311;

  g_autofree gchar *variant_path = g_build_filename (tmpdir, "variant.store",
          NULL);
  g_autofree gchar *variant_bytes = g_memdup2 (valid_bytes, valid_len);
  variant_bytes[0] ^= 0x01;
  if (!g_file_set_contents (variant_path, variant_bytes, valid_len, NULL))
    return 312;
  g_autoptr (wyl_policy_store_t) variant_store = NULL;
  if (open_encrypted_policy_store (variant_path, old_key_path, &variant_store)
      == WYRELOG_E_OK)
    return 313;

  memcpy (variant_bytes, valid_bytes, valid_len);
  ((guint8 *) variant_bytes)[5] = 0xff;
  if (!g_file_set_contents (variant_path, variant_bytes, valid_len, NULL))
    return 314;
  g_clear_pointer (&variant_store, wyl_policy_store_close);
  if (open_encrypted_policy_store (variant_path, old_key_path, &variant_store)
      == WYRELOG_E_OK)
    return 315;

  memcpy (variant_bytes, valid_bytes, valid_len);
  variant_bytes[8] ^= 0x01;
  if (!g_file_set_contents (variant_path, variant_bytes, valid_len, NULL))
    return 316;
  g_clear_pointer (&variant_store, wyl_policy_store_close);
  if (open_encrypted_policy_store (variant_path, old_key_path, &variant_store)
      == WYRELOG_E_OK)
    return 317;

  if (!g_file_set_contents (variant_path, valid_bytes, valid_len - 3, NULL))
    return 318;
  g_clear_pointer (&variant_store, wyl_policy_store_close);
  if (open_encrypted_policy_store (variant_path, old_key_path, &variant_store)
      == WYRELOG_E_OK)
    return 319;

  g_autofree gchar *tmp_write_path = g_strdup_printf ("%s.wyrelog-tmp",
          store_path);
  if (!g_file_set_contents (tmp_write_path, "interrupted", -1, NULL))
    return 320;
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_autofree gchar *mode = NULL;
    if (open_encrypted_policy_store (store_path, old_key_path, &store)
        != WYRELOG_E_OK)
      return 321;
    if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
      return 322;
    if (g_strcmp0 (mode, "development") != 0)
      return 323;
  }

  g_autofree gchar *before_malformed_rotation = NULL;
  gsize before_malformed_rotation_len = 0;
  if (!g_file_get_contents (store_path, &before_malformed_rotation,
      &before_malformed_rotation_len, &error))
    return 324;
  if (rotate_encrypted_policy_store (store_path, old_key_path, new_key_path)
      != WYRELOG_E_CRYPTO)
    return 324;
  g_autofree gchar *after_malformed_rotation = NULL;
  gsize after_malformed_rotation_len = 0;
  if (!g_file_get_contents (store_path, &after_malformed_rotation,
      &after_malformed_rotation_len, &error)
      || after_malformed_rotation_len != before_malformed_rotation_len
      || memcmp (after_malformed_rotation, before_malformed_rotation,
      before_malformed_rotation_len) != 0)
    return 337;
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, new_key_path, &store)
        == WYRELOG_E_OK)
      return 335;
  }
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, old_key_path, &store)
        != WYRELOG_E_OK)
      return 338;
    wyl_policy_service_cvk_info_t cvk = { 0 };
    if (wyl_policy_store_load_service_cvk (store, &cvk) != WYRELOG_E_OK
        || cvk.sealed_cvk_len != 3
        || memcmp (cvk.sealed_cvk, "\x01\x02\x03", 3) != 0) {
      wyl_policy_service_cvk_info_clear (&cvk);
      return 339;
    }
    wyl_policy_service_cvk_info_clear (&cvk);
    if (sqlite3_exec (wyl_policy_store_get_db (store),
        "DELETE FROM service_credential_cvk;", NULL, NULL, NULL)
        != SQLITE_OK)
      return 340;
  }
  if (rotate_encrypted_policy_store (store_path, old_key_path, new_key_path)
      != WYRELOG_E_OK)
    return 341;
  g_clear_pointer (&wrong_store, wyl_policy_store_close);
  if (open_encrypted_policy_store (store_path, old_key_path, &wrong_store)
      == WYRELOG_E_OK)
    return 325;
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_autofree gchar *mode = NULL;
    if (open_encrypted_policy_store (store_path, new_key_path, &store)
        != WYRELOG_E_OK)
      return 326;
    if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
      return 327;
    if (g_strcmp0 (mode, "development") != 0)
      return 328;
    wyl_policy_service_cvk_info_t cvk = { 0 };
    if (wyl_policy_store_load_service_cvk (store, &cvk)
        != WYRELOG_E_NOT_FOUND)
      return 334;
    wyl_policy_service_cvk_info_clear (&cvk);
  }

  if (rotate_encrypted_policy_store_to_failing_provider (store_path,
      new_key_path)
      == WYRELOG_E_OK)
    return 329;
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_autofree gchar *mode = NULL;
    if (open_encrypted_policy_store (store_path, new_key_path, &store)
        != WYRELOG_E_OK)
      return 330;
    if (wyl_policy_store_get_deployment_mode (store, &mode) != WYRELOG_E_OK)
      return 331;
    if (g_strcmp0 (mode, "development") != 0)
      return 332;
    wyl_policy_service_cvk_info_t cvk = { 0 };
    if (wyl_policy_store_load_service_cvk (store, &cvk)
        != WYRELOG_E_NOT_FOUND)
      return 336;
    wyl_policy_service_cvk_info_clear (&cvk);
  }

  (void) g_remove (tmp_write_path);
  (void) g_remove (variant_path);
  (void) g_remove (store_path);
  (void) g_remove (old_key_path);
  (void) g_remove (new_key_path);
  (void) g_remove (wrong_key_path);
  (void) g_rmdir (tmpdir);
  return 0;
}

static gint
count_rows (wyl_policy_store_t *store, const gchar *sql, gint *out_count)
{
  sqlite3_stmt *stmt = NULL;

  if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store), sql, -1, &stmt,
      NULL) != SQLITE_OK)
    return 1;

  int rc = sqlite3_step (stmt);
  if (rc != SQLITE_ROW) {
    sqlite3_finalize (stmt);
    return 2;
  }

  *out_count = sqlite3_column_int (stmt, 0);
  sqlite3_finalize (stmt);
  return 0;
}

typedef struct
{
  guint count;
  gboolean saw_tenant_a;
  gboolean saw_tenant_b;
  gboolean tenant_a_sealed;
  gchar *tenant_a_path;
  gchar *tenant_b_path;
  gchar *tenant_a_uri;
} FactGraphIterProbe;

static void
fact_graph_iter_probe_clear (FactGraphIterProbe *probe)
{
  if (probe == NULL)
    return;
  g_clear_pointer (&probe->tenant_a_path, g_free);
  g_clear_pointer (&probe->tenant_b_path, g_free);
  g_clear_pointer (&probe->tenant_a_uri, g_free);
}

static wyrelog_error_t
fact_graph_iter_probe_cb (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  FactGraphIterProbe *probe = user_data;
  probe->count++;
  if (g_strcmp0 (info->tenant_id, "tenant-a") == 0) {
    probe->saw_tenant_a = TRUE;
    probe->tenant_a_sealed = info->sealed;
    g_free (probe->tenant_a_path);
    g_free (probe->tenant_a_uri);
    probe->tenant_a_path = g_strdup (info->storage_path);
    probe->tenant_a_uri = g_strdup (info->storage_uri);
    if (info->schema_version != 1
        || g_strcmp0 (info->owner_scope, "tenant-a") != 0)
      return WYRELOG_E_POLICY;
  }
  if (g_strcmp0 (info->tenant_id, "tenant-b") == 0) {
    probe->saw_tenant_b = TRUE;
    g_free (probe->tenant_b_path);
    probe->tenant_b_path = g_strdup (info->storage_path);
  }
  return WYRELOG_E_OK;
}

static gboolean
remove_empty_directory_if_present (const gchar *path)
{
  g_autoptr (GError) error = NULL;
  gboolean removed = wyl_test_remove_empty_directory (path, &error);
  if (!removed)
    g_printerr ("fact graph cleanup failed: %s\n",
        error != NULL ? error->message : "unknown native error");
  return removed;
}

static gboolean
cleanup_fact_graph_root (const gchar *root)
{
  if (root == NULL)
    return TRUE;

  static const struct
  {
    const gchar *tenant_id;
    const gchar *graph_id;
  } graph_ids[] = {
    {"tenant-a", "graph-main"},
    {"tenant-a", "graph-sealed"},
    {"tenant-b", "graph-main"},
    {"tenant-a", "graph-legacy"},
    {"tenant-a", "graph-prov"},
    {"tenant-a", "graph-race"},
    {"tenant-a", "graph-shared"},
    {"tenant-b", "graph-shared"},
    {"tenant-a", "graph-aba"},
  };
  gboolean removed = TRUE;
  for (gsize i = 0; i < G_N_ELEMENTS (graph_ids); i++) {
    WylFactGraphLocator locator = { 0 };
    if (wyl_fact_graph_locator_init (&locator, graph_ids[i].tenant_id,
        graph_ids[i].graph_id) != WYRELOG_E_OK) {
      removed = FALSE;
      continue;
    }
    g_autofree gchar *graph_path =
        wyl_fact_graph_locator_descriptive_path (root, &locator);
    wyl_fact_graph_locator_clear (&locator);
    if (graph_path == NULL || !remove_empty_directory_if_present (graph_path))
      removed = FALSE;
  }

  static const gchar *const tenant_ids[] = { "tenant-a", "tenant-b" };
  for (gsize i = 0; i < G_N_ELEMENTS (tenant_ids); i++) {
    g_autofree gchar *tenant_component = NULL;
    if (wyl_fact_graph_component_encode (tenant_ids[i], &tenant_component)
        != WYRELOG_E_OK) {
      removed = FALSE;
      continue;
    }
    g_autofree gchar *tenant_path =
        g_build_filename (root, tenant_component, NULL);
    if (!remove_empty_directory_if_present (tenant_path))
      removed = FALSE;
  }
  if (!remove_empty_directory_if_present (root))
    removed = FALSE;
  gboolean exists = TRUE;
  g_autoptr (GError) error = NULL;
  if (!wyl_test_path_exists (root, &exists, &error)) {
    g_printerr ("fact graph cleanup verification failed: %s\n",
        error != NULL ? error->message : "unknown native error");
    return FALSE;
  }
  return removed && !exists;
}

static wyl_policy_fact_graph_create_options_t
make_fact_graph_options (const gchar *tenant_id, const gchar *graph_id,
    const gchar *fact_root,
    const wyl_policy_fact_graph_relation_t *relations, gsize n_relations,
    const wyl_policy_fact_graph_query_t *queries, gsize n_queries)
{
  wyl_policy_fact_graph_create_options_t opts = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .fact_root = fact_root,
    .schema_version = 1,
    .owner_scope = tenant_id,
    .relations = relations,
    .n_relations = n_relations,
    .queries = queries,
    .n_queries = n_queries,
  };
  return opts;
}

static gchar *
schema_sql_for_name (sqlite3 *db, const gchar *name)
{
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2 (db,
      "SELECT sql FROM main.sqlite_schema WHERE name=?1;", -1, &stmt,
      NULL) != SQLITE_OK)
    return NULL;
  gchar *sql = NULL;
  if (sqlite3_bind_text (stmt, 1, name, -1, SQLITE_TRANSIENT) == SQLITE_OK
      && sqlite3_step (stmt) == SQLITE_ROW)
    sql = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  return sql;
}

static gint
check_restore_promotion_trigger_migration (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9630;
  sqlite3 *db = wyl_policy_store_get_db (store);
  if (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_restore_replacement_update_guard;"
      "DROP TRIGGER fact_graph_provisioning_update_guard;",
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db,
      fixture_restore_replacement_update_guard_pre_promotion_sql,
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db,
      fixture_fact_graph_provisioning_update_guard_pre_promotion_sql,
      NULL, NULL, NULL) != SQLITE_OK)
    return 9631;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9632;
  g_autofree gchar *current = schema_sql_for_name (db,
          "fact_graph_provisioning_update_guard");
  if (current == NULL || strstr (current, "policy_published=1") == NULL)
    return 9633;
  const gchar *needle = "policy_published=1";
  const gchar *at = strstr (current, needle);
  g_autofree gchar *prefix = g_strndup (current, at - current);
  g_autofree gchar *tampered = g_strconcat (prefix, "policy_published=0",
          at + strlen (needle), NULL);
  if (sqlite3_exec (db, "DROP TRIGGER fact_graph_provisioning_update_guard;",
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, tampered, NULL, NULL, NULL) != SQLITE_OK)
    return 9634;
  return wyl_policy_store_create_schema (store) == WYRELOG_E_POLICY ?
         0 : 9635;
}

/* Install one replacement table shape with the given update guard and
 * provisioning insert guard, keeping the other owned triggers canonical. */
static gint
install_restore_replacement_shape (sqlite3 *db, const gchar *table_sql,
    const gchar *update_guard_sql, const gchar *provisioning_insert_sql)
{
  g_autofree gchar *insert_guard = schema_sql_for_name (db,
          "fact_graph_restore_replacement_insert_guard");
  const gchar *delete_guard = fixture_restore_replacement_delete_guard_sql;
  if (insert_guard == NULL || delete_guard == NULL)
    return 1;
  if (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_insert_guard;"
      "DROP TRIGGER fact_graph_restore_replacement_insert_guard;"
      "DROP TRIGGER fact_graph_restore_replacement_update_guard;"
      "DROP TRIGGER fact_graph_restore_replacement_delete_guard;"
      "DROP TABLE fact_graph_restore_replacements;",
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, table_sql, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, insert_guard, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, update_guard_sql, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, delete_guard, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, provisioning_insert_sql, NULL, NULL, NULL)
      != SQLITE_OK)
    return 2;
  return 0;
}

static gint
check_restore_replacement_darwin_evidence_migration (void)
{
  const gchar *update_guards[] = {
    fixture_pre_darwin_evidence_restore_replacement_update_guard_sql,
    fixture_restore_replacement_update_guard_pre_promotion_sql,
  };
  for (guint i = 0; i < G_N_ELEMENTS (update_guards); i++) {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
        || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 9640;
    sqlite3 *db = wyl_policy_store_get_db (store);
    if (install_restore_replacement_shape (db,
        fixture_pre_darwin_evidence_restore_replacement_table_sql,
        update_guards[i],
        fixture_pre_darwin_replacement_fact_graph_provisioning_insert_guard_sql)
        != 0)
      return 9641;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK
        || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 9642;
    g_autofree gchar *table = schema_sql_for_name (db,
            "fact_graph_restore_replacements");
    g_autofree gchar *update_guard = schema_sql_for_name (db,
            "fact_graph_restore_replacement_update_guard");
    g_autofree gchar *provisioning_insert = schema_sql_for_name (db,
            "fact_graph_provisioning_insert_guard");
    if (table == NULL || update_guard == NULL || provisioning_insert == NULL
        || strstr (table, "darwin_operation_evidence BLOB CHECK(") == NULL
        || strstr (update_guard,
        "OLD.darwin_operation_evidence IS NULL AND") == NULL
        || strstr (update_guard,
        "p.darwin_operation_evidence IS NEW.darwin_operation_evidence")
        == NULL
        || strstr (provisioning_insert,
        "NOT (NEW.phase='restore_selected' AND EXISTS(") == NULL)
      return 9643;
  }

  /* An evidence-bearing table or guard that no release shipped stays
   * unowned. */
  for (guint i = 0; i < 2; i++) {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
        || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 9644;
    sqlite3 *db = wyl_policy_store_get_db (store);
    g_autofree gchar *table = schema_sql_for_name (db,
            "fact_graph_restore_replacements");
    g_autofree gchar *update_guard = schema_sql_for_name (db,
            "fact_graph_restore_replacement_update_guard");
    g_autofree gchar *provisioning_insert = schema_sql_for_name (db,
            "fact_graph_provisioning_insert_guard");
    const gchar *needle = "length(darwin_operation_evidence)=56";
    const gchar *at = table == NULL ? NULL : strstr (table, needle);
    if (at == NULL || update_guard == NULL || provisioning_insert == NULL)
      return 9645;
    g_autofree gchar *prefix = g_strndup (table, at - table);
    g_autofree gchar *short_table = g_strconcat (prefix,
            "length(darwin_operation_evidence)=55", at + strlen (needle),
            NULL);
    if (install_restore_replacement_shape (db, i == 0 ? short_table : table,
        i == 0 ? update_guard :
        fixture_pre_darwin_evidence_restore_replacement_update_guard_sql,
        provisioning_insert) != 0)
      return 9646;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
      return 9647;
  }
  return 0;
}

/* Install one tenant replacement table shape with the given update guard and
 * provisioning insert guard, keeping the tenant insert and delete guards
 * canonical. */
static gint
install_tenant_restore_replacement_shape (sqlite3 *db, const gchar *table_sql,
    const gchar *update_guard_sql, const gchar *provisioning_insert_sql)
{
  g_autofree gchar *insert_guard = schema_sql_for_name (db,
          "fact_tenant_restore_replacement_insert_guard");
  g_autofree gchar *delete_guard = schema_sql_for_name (db,
          "fact_tenant_restore_replacement_delete_guard");
  if (insert_guard == NULL || delete_guard == NULL)
    return 1;
  /* Apple's system SQLite defaults legacy_alter_table on; pin the rewriting
   * mode so the rebuild's RENAME hazard is exercised on every host. */
  if (sqlite3_exec (db, "PRAGMA legacy_alter_table=OFF;", NULL, NULL, NULL)
      != SQLITE_OK
      || sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_insert_guard;"
      "DROP TRIGGER fact_tenant_restore_replacement_insert_guard;"
      "DROP TRIGGER fact_tenant_restore_replacement_update_guard;"
      "DROP TRIGGER fact_tenant_restore_replacement_delete_guard;"
      "DROP TABLE fact_tenant_restore_replacements;",
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, table_sql, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, insert_guard, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, update_guard_sql, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, delete_guard, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, provisioning_insert_sql, NULL, NULL, NULL)
      != SQLITE_OK)
    return 2;
  return 0;
}

static gint
check_tenant_restore_replacement_darwin_evidence_migration (void)
{
  const gchar *tables[] = {
    fixture_pre_companion_tenant_restore_replacement_table_sql,
    fixture_pre_selected_tenant_restore_replacement_table_sql,
    fixture_pre_verified_tenant_restore_replacement_table_sql,
    fixture_pre_darwin_evidence_tenant_restore_replacement_table_sql,
  };
  /* Each shipped table opens under both provisioning insert guards that
   * predate the tenant evidence arm. */
  const gchar *insert_guards[] = {
    fixture_pre_darwin_tenant_replacement_fact_graph_provisioning_insert_guard_sql,
    fixture_pre_darwin_replacement_fact_graph_provisioning_insert_guard_sql,
  };
  for (guint i = 0; i < G_N_ELEMENTS (tables); i++) {
    for (guint j = 0; j < G_N_ELEMENTS (insert_guards); j++) {
      g_autoptr (wyl_policy_store_t) store = NULL;
      if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
          || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
        return 9650;
      sqlite3 *db = wyl_policy_store_get_db (store);
      if (install_tenant_restore_replacement_shape (db, tables[i],
          fixture_pre_darwin_evidence_tenant_restore_replacement_update_guard_sql,
          insert_guards[j]) != 0)
        return 9651;
      if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK
          || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
        return 9652;
      g_autofree gchar *table = schema_sql_for_name (db,
              "fact_tenant_restore_replacements");
      g_autofree gchar *update_guard = schema_sql_for_name (db,
              "fact_tenant_restore_replacement_update_guard");
      g_autofree gchar *provisioning_insert = schema_sql_for_name (db,
              "fact_graph_provisioning_insert_guard");
      if (table == NULL || update_guard == NULL
          || provisioning_insert == NULL
          || strstr (table, "darwin_operation_evidence BLOB CHECK(") == NULL
          || strstr (table, "length(darwin_operation_evidence)=56") == NULL
          || strstr (update_guard,
          "OLD.darwin_operation_evidence IS NOT NULL") == NULL
          || strstr (update_guard,
          "'tenant restore replacement is immutable'") == NULL
          || strstr (provisioning_insert,
          "UNION ALL SELECT 1 FROM fact_tenant_restore_replacements AS e "
          "WHERE e.replacement_uuid=NEW.op_uuid") == NULL)
        return 9653;
    }
  }

  /* Shapes no release shipped stay unowned: a 55-byte evidence CHECK, the
   * evidence table with the immutable guard, and the pre-evidence table with
   * the write-once guard. */
  for (guint i = 0; i < 3; i++) {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
        || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 9654;
    sqlite3 *db = wyl_policy_store_get_db (store);
    g_autofree gchar *table = schema_sql_for_name (db,
            "fact_tenant_restore_replacements");
    g_autofree gchar *update_guard = schema_sql_for_name (db,
            "fact_tenant_restore_replacement_update_guard");
    g_autofree gchar *provisioning_insert = schema_sql_for_name (db,
            "fact_graph_provisioning_insert_guard");
    const gchar *needle = "length(darwin_operation_evidence)=56";
    const gchar *at = table == NULL ? NULL : strstr (table, needle);
    if (at == NULL || update_guard == NULL || provisioning_insert == NULL)
      return 9655;
    g_autofree gchar *prefix = g_strndup (table, at - table);
    g_autofree gchar *short_table = g_strconcat (prefix,
            "length(darwin_operation_evidence)=55", at + strlen (needle),
            NULL);
    const gchar *install_table = i == 0 ? short_table : i == 1 ? table :
        fixture_pre_darwin_evidence_tenant_restore_replacement_table_sql;
    const gchar *install_guard = i == 1 ?
        fixture_pre_darwin_evidence_tenant_restore_replacement_update_guard_sql :
        update_guard;
    if (install_tenant_restore_replacement_shape (db, install_table,
        install_guard, provisioning_insert) != 0)
      return 9656;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
      return 9657;
  }

  /* A file-backed store reopens through the open-time provisioning
   * preflight while it still holds the shipped pre-tenant-evidence shape. */
  g_autofree gchar *dir = g_dir_make_tmp ("wyl-tenant-evidence-XXXXXX", NULL);
  if (dir == NULL)
    return 9658;
  g_autofree gchar *path = g_build_filename (dir, "policy.db", NULL);
  wyl_policy_store_t *store = NULL;
  if (wyl_policy_store_open (path, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK
      || install_tenant_restore_replacement_shape (wyl_policy_store_get_db
        (store), fixture_pre_darwin_evidence_tenant_restore_replacement_table_sql,
      fixture_pre_darwin_evidence_tenant_restore_replacement_update_guard_sql,
      fixture_pre_darwin_tenant_replacement_fact_graph_provisioning_insert_guard_sql)
      != 0)
    return 9658;
  g_clear_pointer (&store, wyl_policy_store_close);
  if (wyl_policy_store_open (path, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9659;
  g_autofree gchar *reopened = schema_sql_for_name (wyl_policy_store_get_db
            (store), "fact_graph_provisioning_insert_guard");
  g_clear_pointer (&store, wyl_policy_store_close);
  (void) g_unlink (path);
  (void) g_rmdir (dir);
  if (reopened == NULL || strstr (reopened,
      "UNION ALL SELECT 1 FROM fact_tenant_restore_replacements AS e "
      "WHERE e.replacement_uuid=NEW.op_uuid") == NULL)
    return 9659;
  return 0;
}

static gint
check_restore_selected_predecessor_migration (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-restore-schema-XXXXXX", &error);
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (root == NULL || wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK
      ) return 9620;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a", "tenant-owner", &created)
      != WYRELOG_E_OK || !created) return 9620;
  const wyl_policy_fact_graph_column_t columns[] = { { "subject", "symbol" } };
  const wyl_policy_fact_graph_relation_t relations[] = {
    { "site.node", columns, G_N_ELEMENTS (columns) },
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-old", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &opts, NULL,
      op_uuid) != WYRELOG_E_OK)
    return 9621;
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_autofree gchar *immutable = schema_sql_for_name (db,
          "fact_graph_provisioning_immutable");
  g_autofree gchar *replacement_insert = schema_sql_for_name (db,
          "fact_graph_restore_replacement_insert_guard");
  const gchar *replacement_delete = fixture_restore_replacement_delete_guard_sql;
  if (immutable == NULL || replacement_insert == NULL
      || replacement_delete == NULL)
    return 9622;
  if (sqlite3_exec (db,
      "PRAGMA foreign_keys=OFF;"
      "CREATE TEMP TABLE restore_schema_rows AS SELECT * FROM fact_graph_provisioning;"
      "DROP TRIGGER fact_graph_provisioning_immutable;"
      "DROP TRIGGER fact_graph_provisioning_insert_guard;"
      "DROP TRIGGER fact_graph_provisioning_update_guard;"
      "DROP TABLE fact_graph_provisioning;"
      "DROP TRIGGER fact_graph_restore_replacement_insert_guard;"
      "DROP TRIGGER fact_graph_restore_replacement_update_guard;"
      "DROP TRIGGER fact_graph_restore_replacement_delete_guard;"
      "DROP TABLE fact_graph_restore_replacements;",
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, fixture_pre_selected_fact_graph_provisioning_table_sql,
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, immutable, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db,
      fixture_pre_selected_fact_graph_provisioning_insert_guard_sql,
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db,
      fixture_pre_selected_fact_graph_provisioning_update_guard_sql,
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db,
      "INSERT INTO fact_graph_provisioning SELECT * FROM restore_schema_rows;"
      "DROP TABLE restore_schema_rows;", NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, fixture_pre_selected_restore_replacement_table_sql,
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, replacement_insert, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db,
      fixture_pre_selected_restore_replacement_update_guard_sql,
      NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, replacement_delete, NULL, NULL, NULL) != SQLITE_OK
      || sqlite3_exec (db, "PRAGMA foreign_keys=ON;", NULL, NULL, NULL)
      != SQLITE_OK)
    return 9623;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9624;
  gint count = 0;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graph_provisioning "
      "WHERE tenant_id='tenant-a' AND graph_id='graph-old' AND "
      "phase='reserved';", &count) != 0 || count != 1)
    return 9625;
  g_autofree gchar *provisioning_sql = schema_sql_for_name (db,
          "fact_graph_provisioning");
  g_autofree gchar *replacement_sql = schema_sql_for_name (db,
          "fact_graph_restore_replacements");
  if (provisioning_sql == NULL || replacement_sql == NULL
      || strstr (provisioning_sql, "'restore_selected'") == NULL
      || strstr (replacement_sql, "'selected_pending_cleanup'") == NULL)
    return 9626;
  int selected_rc = sqlite3_exec (db,
          "UPDATE fact_graph_provisioning SET phase='restore_selected' "
          "WHERE tenant_id='tenant-a' AND graph_id='graph-old';",
          NULL, NULL, NULL);
  if ((selected_rc & 0xff) != SQLITE_CONSTRAINT)
    return 9627;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graph_provisioning "
      "WHERE tenant_id='tenant-a' AND graph_id='graph-old' AND "
      "phase='reserved';", &count) != 0 || count != 1)
    return 9628;
  int insert_rc = sqlite3_exec (db,
          "INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
          "store_uuid,stage_basename,expected_lifecycle_generation,"
          "expected_reconciliation_generation,phase,attempt,created_at,updated_at) "
          "SELECT '00000000-0000-7000-8000-000000000001',tenant_id,graph_id,"
          "store_uuid,'provision-00000000-0000-7000-8000-000000000001.sqlite',"
          "expected_lifecycle_generation,expected_reconciliation_generation,"
          "'restore_selected',0,unixepoch(),unixepoch() "
          "FROM fact_graph_provisioning WHERE tenant_id='tenant-a' "
          "AND graph_id='graph-old';", NULL, NULL, NULL);
  if ((insert_rc & 0xff) != SQLITE_CONSTRAINT
      || strstr (sqlite3_errmsg (db), "provisioning authority mismatch") == NULL)
    return 9629;
  return 0;
}

/* A tenant restore keeps its replacement rows from selection until its
 * terminal receipt, and the published proof counts the tenant's graphs
 * against the journal (#1569).  A graph created in that window would wedge
 * the restore and the store's own reopen, so both create paths refuse it
 * with BUSY while any such row names the tenant.  The row is planted with
 * its owner guard and foreign keys off: the fence reads only the tenant. */
static gint
check_store_refuses_graph_create_during_tenant_restore (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-XXXXXX", &error);
  if (root == NULL)
    return 9900;
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9901;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a", "tenant-owner",
      &created) != WYRELOG_E_OK || !created
      || wyl_policy_store_create_tenant (store, "tenant-b", "tenant-owner",
      &created) != WYRELOG_E_OK || !created)
    return 9902;
  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
    {"object", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.edge", columns, G_N_ELEMENTS (columns)},
  };
  const wyl_policy_fact_graph_query_t queries[] = {
    {"site.edge.visible", "site.edge", "wr.fact.read", 1000},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 9903;
  sqlite3 *db = wyl_policy_store_get_db (store);
  if (sqlite3_exec (db,
      "PRAGMA foreign_keys=OFF;"
      "DROP TRIGGER fact_tenant_restore_replacement_insert_guard;"
      "INSERT INTO fact_tenant_restore_replacements("
      "restore_operation_uuid,tenant_id,graph_id,replacement_uuid,"
      "old_provisioning_uuid,store_uuid,tenant_lifecycle_generation,"
      "tenant_reconciliation_generation,graph_lifecycle_generation,"
      "graph_reconciliation_generation,journal_revision,companion_basename,"
      "phase,created_at,updated_at) SELECT "
      "'00000000-0000-7000-8000-000000000101',tenant_id,graph_id,"
      "'00000000-0000-7000-8000-000000000102',"
      "'00000000-0000-7000-8000-000000000103',"
      "'00000000-0000-7000-8000-000000000104',1,1,1,0,1,"
      "'provision-00000000-0000-7000-8000-000000000102.sqlite',"
      "'verified',unixepoch(),unixepoch() FROM fact_graphs "
      "WHERE tenant_id='tenant-a' AND graph_id='graph-main';"
      "PRAGMA foreign_keys=ON;", NULL, NULL, NULL) != SQLITE_OK)
    return 9904;
  gint rows = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_tenant_restore_replacements;", &rows) != 0
      || rows != 1)
    return 9905;

  opts = make_fact_graph_options ("tenant-a", "graph-late", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_BUSY)
    return 9906;
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &opts, NULL,
      op_uuid) != WYRELOG_E_BUSY)
    return 9907;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a';",
      &rows) != 0 || rows != 1)
    return 9908;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graph_provisioning "
      "WHERE tenant_id='tenant-a' AND graph_id='graph-late';", &rows) != 0
      || rows != 0)
    return 9909;

  /* Another tenant is not fenced. */
  opts = make_fact_graph_options ("tenant-b", "graph-late", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 9910;

  /* Once the rows are gone the tenant accepts the graph again. */
  if (sqlite3_exec (db,
      "DROP TRIGGER fact_tenant_restore_replacement_delete_guard;"
      "DELETE FROM fact_tenant_restore_replacements;", NULL, NULL, NULL)
      != SQLITE_OK)
    return 9911;
  opts = make_fact_graph_options ("tenant-a", "graph-late", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 9912;
  return 0;
}

static gint
check_store_manages_fact_graph_registry (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-XXXXXX", &error);
  if (root == NULL)
    return 400;

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 401;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 402;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 403;
  if (wyl_policy_store_create_tenant (store, "tenant-b",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 404;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
    {"object", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.edge", columns, G_N_ELEMENTS (columns)},
  };
  const wyl_policy_fact_graph_query_t queries[] = {
    {"site.edge.visible", "site.edge", "wr.fact.read", 1000},
  };

  g_autofree gchar *tenant_a_uri = NULL;
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, &tenant_a_uri)
      != WYRELOG_E_OK)
    return 405;
  if (tenant_a_uri == NULL || !g_str_has_prefix (tenant_a_uri, "file://"))
    return 406;

  opts = make_fact_graph_options ("tenant-b", "graph-main", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 407;

  gint matches = 0;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graphs;",
      &matches) != 0 || matches != 2)
    return 408;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graph_relations;",
      &matches) != 0 || matches != 2)
    return 409;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graph_relation_columns;",
      &matches) != 0 || matches != 4)
    return 410;
  if (count_rows (store, "SELECT COUNT(*) FROM fact_graph_query_allowlist;",
      &matches) != 0 || matches != 2)
    return 411;

  FactGraphIterProbe probe = { 0 };
  if (wyl_policy_store_foreach_fact_graph (store, NULL,
      fact_graph_iter_probe_cb, &probe) != WYRELOG_E_OK) {
    fact_graph_iter_probe_clear (&probe);
    return 412;
  }
  if (probe.count != 2 || !probe.saw_tenant_a || !probe.saw_tenant_b
      || probe.tenant_a_sealed || g_strcmp0 (probe.tenant_a_uri,
      tenant_a_uri) != 0 || g_strcmp0 (probe.tenant_a_path,
      probe.tenant_b_path) == 0) {
    fact_graph_iter_probe_clear (&probe);
    return 413;
  }

  fact_graph_iter_probe_clear (&probe);
  g_clear_pointer (&store, wyl_policy_store_close);
  if (!cleanup_fact_graph_root (root))
    return 419;
  return 0;
}

/* Unseal is the inverse of wyl_policy_store_seal_fact_graph for the one
 * population that has an inverse, and this pins the asymmetry rather than
 * assuming it away.
 *
 * The seal accepts two populations.  Only the authority-managed one can be
 * undone: the schema refuses to clear the flag on a sealed legacy graph
 * outright ('sealed legacy graph cannot be unsealed'), so that row is terminal
 * by design.  Reporting that as WYRELOG_E_POLICY rather than letting the
 * UPDATE fail is the difference between a rule and a storage fault, and a
 * caller acts on those differently.
 *
 * sealed_at is cleared with the flag.  A timestamp saying when a now-active
 * graph was sealed is an operator-visible lie, and nothing else clears it. */
static gint
check_store_unseals_only_the_reversible_population (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-unseal-XXXXXX", &error);
  if (root == NULL)
    return 9700;

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  gboolean active = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 9701;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9702;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 9703;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };

  /* create_fact_graph leaves lifecycle_state at its default,
   * legacy_unclassified, so this is the terminal population. */
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-legacy", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL) != WYRELOG_E_OK)
    return 9704;
  if (wyl_policy_store_seal_fact_graph (store, "tenant-a", "graph-legacy")
      != WYRELOG_E_OK)
    return 9705;

  gint count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-legacy' AND lifecycle_state='legacy_unclassified' "
      "AND sealed=1 AND sealed_at IS NOT NULL;", &count) != 0 || count != 1)
    return 9706;

  /* Refused as a rule, not as an I/O failure.  Getting E_IO here would tell a
   * caller the store is broken when it is working exactly as designed. */
  WylPolicyAuthorityMutationResult unseal_result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  if (wyl_policy_store_unseal_fact_graph_with_result (store, "tenant-a",
      "graph-legacy", &unseal_result) != WYRELOG_E_OK
      || unseal_result != WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION)
    return 9707;
  if (wyl_policy_store_unseal_fact_graph (store, "tenant-a", "graph-legacy")
      != WYRELOG_E_POLICY)
    return 97071;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-legacy' AND sealed=1;", &count) != 0 || count != 1)
    return 9708;

  /* The authority-managed population, which does have an inverse. */
  wyl_policy_fact_graph_create_options_t prov_opts =
      make_fact_graph_options ("tenant-a", "graph-prov", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &prov_opts, NULL,
      op_uuid) != WYRELOG_E_OK)
    return 9709;
  /* Straight to active through the authority transition rather than a full
   * provisioning run: this test is about the seal edge, not about how a graph
   * reaches active. */
  WylPolicyAuthorityMutationResult mutation =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  if (wyl_policy_store_transition_graph_authority (store, "tenant-a",
      "graph-prov", WYL_POLICY_GRAPH_LIFECYCLE_PROVISIONING,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, WYL_POLICY_GRAPH_ERROR_NONE, 1, 0,
      &mutation) != WYRELOG_E_OK)
    return 9710;
  if (wyl_policy_store_seal_fact_graph (store, "tenant-a", "graph-prov")
      != WYRELOG_E_OK)
    return 9711;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov' AND lifecycle_state='sealed' AND sealed=1 "
      "AND sealed_at IS NOT NULL;", &count) != 0 || count != 1)
    return 9712;

  if (wyl_policy_store_unseal_fact_graph_with_result (store, "tenant-a",
      "graph-prov", &unseal_result) != WYRELOG_E_OK
      || unseal_result != WYL_POLICY_AUTHORITY_MUTATION_APPLIED)
    return 9713;

  /* Back to active, the flag clear, and the timestamp gone with it.  The
   * lifecycle generation advances on both edges: a seal and an unseal are two
   * transitions, not one round trip that cancels out. */
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov' AND lifecycle_state='active' AND sealed=0 "
      "AND sealed_at IS NULL AND lifecycle_generation=4;", &count) != 0
      || count != 1)
    return 9714;
  if (wyl_policy_store_fact_graph_is_active (store, "tenant-a", "graph-prov",
      &active) != WYRELOG_E_OK || !active)
    return 9715;

  /* Idempotent, like seal: unsealing an unsealed graph is not an error, and it
   * writes nothing -- the generation does not move again. */
  if (wyl_policy_store_unseal_fact_graph_with_result (store, "tenant-a",
      "graph-prov", &unseal_result) != WYRELOG_E_OK
      || unseal_result != WYL_POLICY_AUTHORITY_MUTATION_STALE)
    return 9716;
  if (wyl_policy_store_unseal_fact_graph (store, "tenant-a", "graph-prov")
      != WYRELOG_E_OK)
    return 9718;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov' AND lifecycle_generation=4;", &count) != 0
      || count != 1)
    return 9717;

  /* A degraded graph reports OK, not POLICY, and that is pinned rather than
   * reasoned: the schema permits sealed = 1 only for 'sealed' and
   * 'legacy_unclassified', so a degraded graph is never durably sealed and
   * takes the not-sealed early return.  A comment claiming this refuses
   * degraded would send the next caller looking for a branch that cannot
   * fire, instead of reading the lifecycle themselves. */
  if (wyl_policy_store_transition_graph_authority (store, "tenant-a",
      "graph-prov", WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED, WYL_POLICY_GRAPH_ERROR_IDENTITY,
      4, 0, &mutation) != WYRELOG_E_OK)
    return 9722;
  if (wyl_policy_store_unseal_fact_graph (store, "tenant-a", "graph-prov")
      != WYRELOG_E_OK)
    return 9723;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov' AND lifecycle_state='degraded';",
      &count) != 0 || count != 1)
    return 9724;

  /* Two tenants, one graph name, both sealed, and only one is asked to
   * unseal.  Placement matters: each assertion above reaches at most one row
   * carrying its graph_id, so an UPDATE scoped to graph_id alone selects the
   * same row the tenant-scoped one would and the mutation survives.  Two
   * tenants holding one graph name, both sealed at the moment of the call, is
   * what separates them. */
  gboolean tenant_b = FALSE;
  if (wyl_policy_store_create_tenant (store, "tenant-b",
      "tenant-owner", &tenant_b)
      != WYRELOG_E_OK || !tenant_b)
    return 9725;
  for (gsize i = 0; i < 2; i++) {
    const gchar *owner = (i == 0) ? "tenant-a" : "tenant-b";
    wyl_policy_fact_graph_create_options_t pair_opts =
        make_fact_graph_options (owner, "graph-shared", root, relations,
            G_N_ELEMENTS (relations), NULL, 0);
    gchar pair_uuid[WYL_ID_STRING_BUF] = { 0 };
    if (wyl_policy_store_create_fact_graph_provisioning (store, &pair_opts,
        NULL, pair_uuid) != WYRELOG_E_OK)
      return 9726;
    if (wyl_policy_store_transition_graph_authority (store, owner,
        "graph-shared", WYL_POLICY_GRAPH_LIFECYCLE_PROVISIONING,
        WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, WYL_POLICY_GRAPH_ERROR_NONE, 1, 0,
        &mutation) != WYRELOG_E_OK)
      return 9727;
    if (wyl_policy_store_seal_fact_graph (store, owner, "graph-shared")
        != WYRELOG_E_OK)
      return 9729;
  }
  if (wyl_policy_store_unseal_fact_graph (store, "tenant-a", "graph-shared")
      != WYRELOG_E_OK)
    return 9730;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE graph_id='graph-shared' "
      "AND lifecycle_state='sealed' AND sealed=1;", &count) != 0 || count != 1)
    return 9731;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-b' "
      "AND graph_id='graph-shared' AND lifecycle_state='sealed';",
      &count) != 0 || count != 1)
    return 9732;

  /* Refusals.  A graph that does not exist is NOT_FOUND rather than a silent
   * success, and a malformed name is INVALID rather than a lookup. */
  if (wyl_policy_store_unseal_fact_graph (store, "tenant-a", "graph-missing")
      != WYRELOG_E_NOT_FOUND)
    return 9718;
  if (wyl_policy_store_unseal_fact_graph (store, "tenant-a", "../escape")
      != WYRELOG_E_INVALID)
    return 9719;
  if (wyl_policy_store_unseal_fact_graph (store, "../escape", "graph-prov")
      != WYRELOG_E_INVALID)
    return 9733;
  /* 9719 and 9733 pin the contract, not this function's own guards.
   * read_graph_authority is the first thing the unseal calls and it revalidates
   * both names, so neither of those two dies when this function's guards go:
   * measured with the NULL-store check as the only guard left, both still pass
   * and exactly one assertion goes red -- 9734 below.  They stay as contract
   * guards; they are not coverage.
   *
   * 9734 is the one that pins a guard of this function's own.  The callee
   * repeats wyl_policy_store_tenant_id_is_valid but not
   * fact_graph_component_is_valid, and the two disagree: "a+b" carries no
   * space, control byte or '/' so the tenant check accepts it, while the
   * component check admits only alphanumerics and '.', '_', ':', '-'.  Delete
   * fact_graph_component_is_valid and the call reaches a lookup that misses,
   * so NOT_FOUND arrives here instead of INVALID.  Deleting
   * wyl_policy_store_tenant_id_is_valid alone still survives, and that one is
   * genuinely subsumed by the callee rather than merely untested. */
  if (wyl_policy_store_unseal_fact_graph (store, "a+b", "graph-prov")
      != WYRELOG_E_INVALID)
    return 9734;
  if (wyl_policy_store_unseal_fact_graph (NULL, "tenant-a", "graph-prov")
      != WYRELOG_E_INVALID)
    return 9720;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (!cleanup_fact_graph_root (root))
    return 9721;
  return 0;
}

typedef struct
{
  sqlite3 *rival;
  const gchar *graph_id;
  gboolean aba;
  gboolean fired;
} UnsealRaceProbe;

/* Move the row out from under the unseal, from a second connection on the same
 * file, in the window between the read that classifies it and the write that
 * moves it.  The authorizer fires while the UPDATE is being prepared -- after
 * the classification, before the step, with no write lock held -- which is the
 * one place a racing writer can land. */
static int
unseal_race_authorizer (void *user_data, int action, const char *arg0,
    const char *arg1, const char *arg2, const char *arg3)
{
  UnsealRaceProbe *probe = user_data;

  (void) arg1;
  (void) arg2;
  (void) arg3;
  if (probe->fired || action != SQLITE_UPDATE
      || g_strcmp0 (arg0, "fact_graphs") != 0)
    return SQLITE_OK;
  probe->fired = TRUE;
  {
    g_autofree gchar *degrade = g_strdup_printf (
      "UPDATE fact_graphs SET lifecycle_state='degraded', sealed=0, "
      "sealed_at=NULL, last_error_class='identity', "
      "lifecycle_generation=lifecycle_generation+1, "
      "updated_at=unixepoch() WHERE tenant_id='tenant-a' "
      "AND graph_id='%s';", probe->graph_id);
    (void) sqlite3_exec (probe->rival, degrade, NULL, NULL, NULL);
  }
  if (!probe->aba)
    return SQLITE_OK;

  /* Recover and re-seal, so the row reads 'sealed' again by the time the stale
   * UPDATE runs.  A compare-and-swap on the state alone matches this new
   * sealed row and reopens a graph somebody deliberately re-sealed after
   * recovery; only the generation tells the two sealed rows apart. */
  {
    g_autofree gchar *recover = g_strdup_printf (
      "UPDATE fact_graphs SET lifecycle_state='active', "
      "last_error_class='none', "
      "lifecycle_generation=lifecycle_generation+1, "
      "reconciliation_generation=reconciliation_generation+1, "
      "updated_at=unixepoch() WHERE tenant_id='tenant-a' "
      "AND graph_id='%s';", probe->graph_id);
    (void) sqlite3_exec (probe->rival, recover, NULL, NULL, NULL);
    g_autofree gchar *reseal = g_strdup_printf (
      "UPDATE fact_graphs SET lifecycle_state='sealed', sealed=1, "
      "sealed_at=unixepoch(), "
      "lifecycle_generation=lifecycle_generation+1, "
      "updated_at=unixepoch() WHERE tenant_id='tenant-a' "
      "AND graph_id='%s';", probe->graph_id);
    (void) sqlite3_exec (probe->rival, reseal, NULL, NULL, NULL);
  }
  return SQLITE_OK;
}

/* The UPDATE repeats the state and the flag it already read and matches the
 * lifecycle generation it read with them.  The generation is the term that
 * stands between a lost race and a wrong write: deleting the state and flag
 * repeat alone leaves this test green, and deleting the generation term alone
 * is what fails it, at the ABA case below.
 *
 * graph_authority_mutex does not cover this: it is a member of the store
 * handle, so two handles on one database file each hold their own.  A second
 * writer -- another process, or another handle here -- can move the row after
 * this function classifies it.
 *
 * With the compare-and-swap the stale UPDATE matches nothing and the unseal is
 * a no-op over a row somebody else owns now.  With all three terms gone the
 * UPDATE matches, and the schema catches what the code did not: measured, the
 * abort is
 * 'graph transition requires reconciliation' -- degraded reaches active only
 * with a reconciliation-generation bump, and this write does not make one.
 * The caller is then told the store failed rather than that it lost a
 * race.  Either way the row must stay
 * degraded -- a graph whose identity check failed must not come back active. */
static gint
check_store_unseal_loses_a_race_without_writing (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *dir = g_dir_make_tmp ("wyl-unseal-race-XXXXXX", &error);
  if (dir == NULL)
    return 9740;
  g_autofree gchar *path = g_build_filename (dir, "policy.db", NULL);

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (path, &store) != WYRELOG_E_OK)
    return 9741;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9742;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 9743;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-unseal-race-root-XXXXXX", &error);
  if (root == NULL)
    return 9744;
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-race", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &opts, NULL,
      op_uuid) != WYRELOG_E_OK)
    return 9745;
  WylPolicyAuthorityMutationResult mutation =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  if (wyl_policy_store_transition_graph_authority (store, "tenant-a",
      "graph-race", WYL_POLICY_GRAPH_LIFECYCLE_PROVISIONING,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, WYL_POLICY_GRAPH_ERROR_NONE, 1, 0,
      &mutation) != WYRELOG_E_OK)
    return 9746;
  if (wyl_policy_store_seal_fact_graph (store, "tenant-a", "graph-race")
      != WYRELOG_E_OK)
    return 9747;

  /* sqlite3_open hands back a connection even when it fails, and documents
   * that it must be closed regardless; sqlite3_close (NULL) is a no-op. */
  sqlite3 *rival = NULL;
  if (sqlite3_open (path, &rival) != SQLITE_OK) {
    sqlite3_close (rival);
    return 9748;
  }
  UnsealRaceProbe probe = { rival, "graph-race", FALSE, FALSE };
  sqlite3_set_authorizer (wyl_policy_store_get_db (store),
      unseal_race_authorizer, &probe);
  WylPolicyAuthorityMutationResult race_result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  wyrelog_error_t race_rc =
      wyl_policy_store_unseal_fact_graph_with_result (store, "tenant-a",
          "graph-race", &race_result);
  sqlite3_set_authorizer (wyl_policy_store_get_db (store), NULL, NULL);
  sqlite3_close (rival);

  /* The seam has to have fired, or this test proves nothing about a race. */
  if (!probe.fired)
    return 9749;
  if (race_rc != WYRELOG_E_OK
      || race_result != WYL_POLICY_AUTHORITY_MUTATION_STALE)
    return 9750;

  gint count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-race' AND lifecycle_state='degraded' "
      "AND sealed=0 AND last_error_class='identity';", &count) != 0
      || count != 1)
    return 9751;

  /* Second case: ABA.  The rival degrades the row, recovers it, and re-seals
   * it, so the stale UPDATE meets a row that reads 'sealed' again -- a
   * different row, at a later generation.  A compare-and-swap on the state
   * alone matches it and reopens a graph somebody deliberately re-sealed after
   * a failed identity check; the generation is what tells the two apart.
   *
   * This needs its own invocation and its own assertion.  Sharing the first
   * case's assertion would be worse than useless: it expects the row to end
   * degraded, which is the non-ABA outcome, so an ABA run would fail on
   * correct code. */
  wyl_policy_fact_graph_create_options_t aba_opts =
      make_fact_graph_options ("tenant-a", "graph-aba", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  gchar aba_uuid[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &aba_opts, NULL,
      aba_uuid) != WYRELOG_E_OK)
    return 9753;
  if (wyl_policy_store_transition_graph_authority (store, "tenant-a",
      "graph-aba", WYL_POLICY_GRAPH_LIFECYCLE_PROVISIONING,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, WYL_POLICY_GRAPH_ERROR_NONE, 1, 0,
      &mutation) != WYRELOG_E_OK)
    return 9754;
  if (wyl_policy_store_seal_fact_graph (store, "tenant-a", "graph-aba")
      != WYRELOG_E_OK)
    return 9755;

  sqlite3 *aba_rival = NULL;
  if (sqlite3_open (path, &aba_rival) != SQLITE_OK) {
    sqlite3_close (aba_rival);
    return 9756;
  }
  UnsealRaceProbe aba_probe = { aba_rival, "graph-aba", TRUE, FALSE };
  sqlite3_set_authorizer (wyl_policy_store_get_db (store),
      unseal_race_authorizer, &aba_probe);
  WylPolicyAuthorityMutationResult aba_result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  wyrelog_error_t aba_rc =
      wyl_policy_store_unseal_fact_graph_with_result (store, "tenant-a",
          "graph-aba", &aba_result);
  sqlite3_set_authorizer (wyl_policy_store_get_db (store), NULL, NULL);
  sqlite3_close (aba_rival);

  if (!aba_probe.fired)
    return 9757;
  if (aba_rc != WYRELOG_E_OK
      || aba_result != WYL_POLICY_AUTHORITY_MUTATION_STALE)
    return 9758;
  /* Still sealed.  The generation CAS refused the stale update; without it the
   * state CAS matches the re-sealed row and this comes back active. */
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-aba' AND lifecycle_state='sealed' AND sealed=1;",
      &count) != 0 || count != 1)
    return 9759;

  /* Exercise the integer ceiling before the UPDATE can wrap.  The normal
   * authority trigger intentionally prevents manufacturing this state, so
   * temporarily remove only that guard in this isolated test database.  The
   * operation rejects at the integer ceiling before preparing an UPDATE, so
   * the missing trigger cannot affect the assertion and the store is closed
   * immediately afterward. */
  sqlite3 *db = wyl_policy_store_get_db (store);
  if (sqlite3_exec (db, "DROP TRIGGER fact_graph_authority_update_guard;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 9760;
  if (sqlite3_exec (db,
      "UPDATE fact_graphs SET lifecycle_generation=9223372036854775807, "
      "lifecycle_state='sealed', sealed=1, last_error_class='none' "
      "WHERE tenant_id='tenant-a' AND graph_id='graph-aba';",
      NULL, NULL, NULL) != SQLITE_OK)
    return 9761;
  WylPolicyAuthorityMutationResult max_result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  if (wyl_policy_store_unseal_fact_graph_with_result (store, "tenant-a",
      "graph-aba", &max_result) != WYRELOG_E_POLICY
      || max_result != WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION)
    return 9763;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (!cleanup_fact_graph_root (root))
    return 9752;
  /* The database this test makes lives outside the fact root, so the root
   * cleanup above does not reach it.  Leaving 768K behind on each passing run
   * fills a tmpfs builder and surfaces as an unrelated test running out of
   * space.  Most other g_dir_make_tmp callers here do strand their directory,
   * because a *.wyrelog-lock file survives and g_rmdir then fails; that is not
   * a reason to add another. */
  (void) g_unlink (path);
  (void) g_rmdir (dir);
  return 0;
}

static gint
check_store_seals_fact_graph_registry (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-seal-XXXXXX", &error);
  if (root == NULL)
    return 420;

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  gboolean active = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 421;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 422;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 423;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-sealed", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 424;
  if (wyl_policy_store_fact_graph_is_active (store, "tenant-a",
      "graph-sealed", &active) != WYRELOG_E_OK || !active)
    return 425;
  if (wyl_policy_store_seal_fact_graph (store, "tenant-a", "graph-sealed")
      != WYRELOG_E_OK)
    return 426;
  if (wyl_policy_store_fact_graph_is_active (store, "tenant-a",
      "graph-sealed", &active) != WYRELOG_E_OK || active)
    return 427;
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 428;
  if (wyl_policy_store_seal_fact_graph (store, "tenant-a", "graph-sealed")
      != WYRELOG_E_OK)
    return 429;

  if (wyl_policy_store_set_tenant_sealed (store, "tenant-a", TRUE)
      != WYRELOG_E_OK)
    return 430;
  opts = make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 431;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (!cleanup_fact_graph_root (root))
    return 432;
  return 0;
}

static gint
check_store_rejects_fact_graph_registry_escapes (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-esc-XXXXXX", &error);
  g_autofree gchar *outside = wyl_test_make_secure_fact_root
        ("wyl-facts-out-XXXXXX", &error);
  if (root == NULL || outside == NULL)
    return 440;

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 441;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 442;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 443;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "../escape", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_INVALID)
    return 444;
  opts = make_fact_graph_options ("tenant-a", "bad/name", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_INVALID)
    return 445;

  g_autofree gchar *tenant_component = NULL;
  if (wyl_fact_graph_component_encode ("tenant-a", &tenant_component)
      != WYRELOG_E_OK)
    return 446;
  g_autofree gchar *tenant_link = g_build_filename (root, tenant_component,
          NULL);
  if (!wyl_test_create_directory_alias (tenant_link, outside, &error))
    return 446;
  opts = make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 447;

  if (!wyl_test_remove_directory_alias (tenant_link, &error))
    return 448;
  g_clear_pointer (&store, wyl_policy_store_close);
  (void) g_rmdir (root);
  (void) g_rmdir (outside);
  return 0;
}

static gint
check_store_rejects_fact_graph_reserved_metadata (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-rsv-XXXXXX", &error);
  if (root == NULL)
    return 460;

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 461;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 462;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 463;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t reserved_relations[] = {
    {"wr.bad", columns, G_N_ELEMENTS (columns)},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-main", root,
          reserved_relations, G_N_ELEMENTS (reserved_relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 464;

  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  const wyl_policy_fact_graph_query_t queries[] = {
    {"site.node.query", "site.node", "wr.fact.missing", 100},
  };
  opts = make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), queries, G_N_ELEMENTS (queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 465;

  const wyl_policy_fact_graph_query_t reserved_queries[] = {
    {"wr.node.query", "site.node", "wr.fact.read", 100},
  };
  opts = make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), reserved_queries,
          G_N_ELEMENTS (reserved_queries));
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 469;

  const wyl_policy_fact_graph_column_t reserved_columns[] = {
    {"wr.subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t column_relations[] = {
    {"site.bad_columns", reserved_columns, G_N_ELEMENTS (reserved_columns)},
  };
  opts = make_fact_graph_options ("tenant-a", "graph-main", root,
          column_relations, G_N_ELEMENTS (column_relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY)
    return 466;

  opts = make_fact_graph_options ("tenant-a", "wr.graph", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_INVALID)
    return 467;

  opts = make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  opts.owner_scope = "tenant-b";
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_INVALID)
    return 468;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (!cleanup_fact_graph_root (root))
    return 470;
  return 0;
}

static gint
check_store_fact_graph_metadata_only (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-meta-XXXXXX", &error);
  if (root == NULL)
    return 480;

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 481;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 482;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 483;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
    {"details_ref", "compound_ref"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 484;

  gint matches = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM sqlite_master "
      "WHERE type = 'table' AND ("
      "name LIKE '%fact_row%' OR name LIKE '%tuple%' OR "
      "name LIKE '%payload%' OR name LIKE '%edb%');", &matches) != 0)
    return 485;
  if (matches != 0)
    return 486;
  if (count_rows (store,
      "SELECT COUNT(*) FROM pragma_table_info('fact_graphs') "
      "WHERE name IN ('payload', 'tuple', 'row_value', 'fact_value', "
      "'compound_payload');", &matches) != 0)
    return 487;
  if (matches != 0)
    return 488;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (!cleanup_fact_graph_root (root))
    return 489;
  return 0;
}

static gboolean
directory_is_empty (const gchar *path)
{
  g_autoptr (GDir) directory = g_dir_open (path, 0, NULL);
  return directory != NULL && g_dir_read_name (directory) == NULL;
}

static gint
check_store_pins_fact_root_identity (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-pin-XXXXXX", &error);
  g_autofree gchar *other_root = wyl_test_make_secure_fact_root
        ("wyl-facts-other-XXXXXX", &error);
  if (root == NULL || other_root == NULL)
    return 490;
  g_autofree gchar *old_root = g_strdup_printf ("%s.old", root);

  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 491;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 492;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 493;
  if (wyl_policy_store_create_tenant (store, "tenant-b",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 494;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 495;

  opts = make_fact_graph_options ("tenant-b", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 496;

  opts = make_fact_graph_options ("tenant-a", "graph-sealed", other_root,
          relations, G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY || !directory_is_empty (other_root))
    return 497;

  if (g_rename (root, old_root) != 0
      || !wyl_test_create_secure_directory (root, &error))
    return 498;
  opts = make_fact_graph_options ("tenant-a", "graph-sealed", root,
          relations, G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_POLICY || !directory_is_empty (root))
    return 499;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (!remove_empty_directory_if_present (root)
      || !remove_empty_directory_if_present (other_root)
      || !cleanup_fact_graph_root (old_root))
    return 500;
  return 0;
}

static gint
check_permission_seed (wyl_policy_store_t *store, const gchar *perm_id,
    const gchar *klass, gint error_base)
{
  g_autofree gchar *sql = g_strdup_printf ("SELECT COUNT(*) FROM permissions "
          "WHERE perm_id = '%s' AND class = '%s';",
          perm_id, klass);
  gint matches = 0;
  if (count_rows (store, sql, &matches) != 0)
    return error_base;
  return matches == 1 ? 0 : error_base + 1;
}

static gint
check_role_permission_seed (wyl_policy_store_t *store, const gchar *role_id,
    const gchar *perm_id, gboolean expected, gint error_base)
{
  g_autofree gchar *sql =
      g_strdup_printf ("SELECT COUNT(*) FROM role_permissions "
          "WHERE role_id = '%s' AND perm_id = '%s';",
          role_id, perm_id);
  gint matches = 0;
  if (count_rows (store, sql, &matches) != 0)
    return error_base;
  return (matches == (expected ? 1 : 0)) ? 0 : error_base + 1;
}

static gint
check_store_seeds_builtin_catalog (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 200;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 201;

  gboolean exists = FALSE;
  if (wyl_policy_store_role_exists (store, "wr.auditor", &exists)
      != WYRELOG_E_OK)
    return 202;
  if (!exists)
    return 203;
  if (wyl_policy_store_permission_exists (store, "wr.audit.read", &exists)
      != WYRELOG_E_OK)
    return 204;
  if (!exists)
    return 205;

  gint matches = 0;
  if (count_rows (store, "SELECT COUNT(*) FROM roles "
      "WHERE role_id = 'wr.auditor';", &matches) != 0)
    return 206;
  if (matches != 1)
    return 207;

  if (count_rows (store, "SELECT COUNT(*) FROM permissions "
      "WHERE perm_id = 'wr.audit.read';", &matches) != 0)
    return 208;
  if (matches != 1)
    return 209;
  if (count_rows (store, "SELECT COUNT(*) FROM permissions "
      "WHERE perm_id = 'wr.login.skip_mfa' "
      "AND class = 'critical';", &matches) != 0)
    return 210;
  if (matches != 1)
    return 211;

  struct
  {
    const gchar *perm_id;
    const gchar *klass;
  } permission_seeds[] = {
    {"wr.policy.read", "sensitive"},
    {"wr.policy.write", "critical"},
    {"wr.policy.grant_role", "critical"},
    {"wr.audit.read", "sensitive"},
    {"wr.audit.write", "critical"},
    {"wr.login.skip_mfa", "critical"},
    {"wr.graph.manage", "critical"},
    {"wr.fact.append", "critical"},
    {"wr.fact.retract", "critical"},
    {"wr.fact.update", "critical"},
    {"wr.fact.forget", "critical"},
    {"wr.fact.repair", "critical"},
    {"wr.fact.read", "sensitive"},
    {"wr.datalog.query", "sensitive"},
    {"wr.datalog.infer", "sensitive"},
    {"wr.schema.manage", "critical"},
    {"wr.service_principal.manage", "critical"},
    {"wr.service_credential.manage", "critical"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (permission_seeds); i++) {
    gint rc = check_permission_seed (store, permission_seeds[i].perm_id,
            permission_seeds[i].klass, (gint) (300 + (i * 2)));
    if (rc != 0)
      return rc;
  }

  struct
  {
    const gchar *role_id;
    const gchar *perm_id;
    gboolean expected;
  } role_permission_seeds[] = {
    {"wr.system_admin", "wr.policy.write", FALSE},
    {"wr.service_admin", "wr.policy.write", FALSE},
    {"wr.auditor", "wr.audit.read", FALSE},
    {"wr.system_agent", "wr.audit.write", FALSE},
    {"wr.system_admin", "wr.login.skip_mfa", FALSE},
    {"wr.service_admin", "wr.login.skip_mfa", FALSE},
    {"wr.auditor", "wr.login.skip_mfa", FALSE},
    {"wr.system_agent", "wr.login.skip_mfa", FALSE},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (role_permission_seeds); i++) {
    gint rc = check_role_permission_seed (store,
            role_permission_seeds[i].role_id, role_permission_seeds[i].perm_id,
            role_permission_seeds[i].expected, (gint) (260 + (i * 2)));
    if (rc != 0)
      return rc;
  }

  if (wyl_policy_store_upsert_role (store, "site.local-admin",
      "local admin") != WYRELOG_E_OK)
    return 212;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 213;
  if (wyl_policy_store_role_exists (store, "site.local-admin", &exists)
      != WYRELOG_E_OK)
    return 214;
  if (!exists)
    return 215;

  if (count_rows (store, "SELECT COUNT(*) FROM roles "
      "WHERE role_id = 'wr.auditor';", &matches) != 0)
    return 216;
  if (matches != 1)
    return 217;

  return 0;
}

static gint
check_store_rejects_builtin_catalog_drift (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 216;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 217;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "UPDATE roles SET role_name = 'changed auditor' "
      "WHERE role_id = 'wr.auditor';", NULL, NULL, NULL) != SQLITE_OK)
    return 218;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
    return 219;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 220;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 221;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "UPDATE permissions SET class = 'basic' "
      "WHERE perm_id = 'wr.audit.read';", NULL, NULL, NULL) != SQLITE_OK)
    return 222;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
    return 223;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 224;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 225;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "INSERT INTO roles (role_id, role_name, description, created_at, "
      "modified_at) VALUES ('wr.unregistered', 'unregistered', "
      "'raw', unixepoch(), unixepoch());", NULL, NULL, NULL) != SQLITE_OK)
    return 226;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
    return 227;

  g_clear_pointer (&store, wyl_policy_store_close);
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 228;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 229;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "INSERT INTO permissions (perm_id, perm_name, class, created_at) "
      "VALUES ('wr.unregistered.read', 'unregistered read', 'basic', "
      "unixepoch());", NULL, NULL, NULL) != SQLITE_OK)
    return 230;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
    return 231;

  return 0;
}

static gint
check_store_rejects_builtin_catalog_upsert_drift (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 232;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 233;
  register_test_human (store, "subject");

  if (wyl_policy_store_upsert_role (store, "wr.auditor", "auditor")
      != WYRELOG_E_OK)
    return 234;
  if (wyl_policy_store_upsert_role (store, "wr.auditor", "changed auditor")
      != WYRELOG_E_POLICY)
    return 235;

  if (wyl_policy_store_upsert_permission (store, "wr.audit.read",
      "audit read", "sensitive") != WYRELOG_E_OK)
    return 236;
  if (wyl_policy_store_upsert_permission (store, "wr.audit.read",
      "changed audit read", "sensitive") != WYRELOG_E_POLICY)
    return 237;
  if (wyl_policy_store_upsert_permission (store, "wr.login.skip_mfa",
      "login skip mfa", "critical") != WYRELOG_E_OK)
    return 242;
  if (wyl_policy_store_upsert_permission (store, "wr.login.skip_mfa",
      "login skip mfa", "sensitive") != WYRELOG_E_POLICY)
    return 243;
  if (wyl_policy_store_upsert_permission (store, "wr.audit.read",
      "audit read", "basic") != WYRELOG_E_POLICY)
    return 238;
  if (wyl_policy_store_upsert_role (store, "wr.unregistered",
      "unregistered") != WYRELOG_E_POLICY)
    return 239;
  if (wyl_policy_store_upsert_permission (store, "wr.unregistered.read",
      "unregistered read", "basic") != WYRELOG_E_POLICY)
    return 240;
  if (wyl_policy_store_apply_direct_permission_mutation (store, "subject",
      "wr.unregistered.read", "scope", TRUE) != WYRELOG_E_POLICY)
    return 241;

  return 0;
}

typedef struct
{
  const gchar *subject_id;
  const gchar *perm_id;
  const gchar *scope;
  const gchar *operation;
  guint matches;
} DirectPermissionExpect;

static wyrelog_error_t
direct_permission_expect_cb (const gchar *subject_id, const gchar *perm_id,
    const gchar *scope, gpointer user_data)
{
  DirectPermissionExpect *expect = user_data;

  if (g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (perm_id, expect->perm_id) == 0
      && g_strcmp0 (scope, expect->scope) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
direct_permission_event_expect_cb (const gchar *subject_id,
    const gchar *perm_id, const gchar *scope, const gchar *operation,
    gpointer user_data)
{
  DirectPermissionExpect *expect = user_data;

  if (g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (perm_id, expect->perm_id) == 0
      && g_strcmp0 (scope, expect->scope) == 0
      && g_strcmp0 (operation, expect->operation) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *subject_id;
  const gchar *perm_id;
  const gchar *scope;
  const gchar *state;
  guint matches;
} PermissionStateExpect;

typedef struct
{
  gint64 event_id;
  const gchar *subject_id;
  const gchar *perm_id;
  const gchar *scope;
  const gchar *event;
  const gchar *from_state;
  const gchar *to_state;
  guint matches;
} PermissionStateEventExpect;

typedef struct
{
  const gchar *subject_id;
  const gchar *state;
  guint matches;
} PrincipalStateExpect;

typedef struct
{
  gint64 event_id;
  const gchar *subject_id;
  const gchar *event;
  const gchar *from_state;
  const gchar *to_state;
  guint matches;
} PrincipalEventExpect;

static wyrelog_error_t
permission_state_expect_cb (const gchar *subject_id, const gchar *perm_id,
    const gchar *scope, const gchar *state, gpointer user_data)
{
  PermissionStateExpect *expect = user_data;

  if (g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (perm_id, expect->perm_id) == 0
      && g_strcmp0 (scope, expect->scope) == 0
      && g_strcmp0 (state, expect->state) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
permission_state_event_expect_cb (gint64 event_id, const gchar *subject_id,
    const gchar *perm_id, const gchar *scope, const gchar *event,
    const gchar *from_state, const gchar *to_state, gpointer user_data)
{
  PermissionStateEventExpect *expect = user_data;

  if ((expect->event_id <= 0 || event_id == expect->event_id)
      && g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (perm_id, expect->perm_id) == 0
      && g_strcmp0 (scope, expect->scope) == 0
      && g_strcmp0 (event, expect->event) == 0
      && g_strcmp0 (from_state, expect->from_state) == 0
      && g_strcmp0 (to_state, expect->to_state) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
principal_state_expect_cb (const gchar *subject_id, const gchar *state,
    gpointer user_data)
{
  PrincipalStateExpect *expect = user_data;

  if (g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (state, expect->state) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
principal_event_expect_cb (gint64 event_id, const gchar *subject_id,
    const gchar *event, const gchar *from_state, const gchar *to_state,
    gpointer user_data)
{
  PrincipalEventExpect *expect = user_data;

  if ((expect->event_id <= 0 || event_id == expect->event_id)
      && g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (event, expect->event) == 0
      && g_strcmp0 (from_state, expect->from_state) == 0
      && g_strcmp0 (to_state, expect->to_state) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *session_id;
  const gchar *state;
  guint matches;
} SessionStateExpect;

typedef struct
{
  gint64 event_id;
  const gchar *session_id;
  const gchar *event;
  const gchar *from_state;
  const gchar *to_state;
  guint matches;
} SessionEventExpect;

static wyrelog_error_t
session_state_expect_cb (const gchar *session_id, const gchar *state,
    gpointer user_data)
{
  SessionStateExpect *expect = user_data;

  if (g_strcmp0 (session_id, expect->session_id) == 0
      && g_strcmp0 (state, expect->state) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
session_event_expect_cb (gint64 event_id, const gchar *session_id,
    const gchar *event, const gchar *from_state, const gchar *to_state,
    gpointer user_data)
{
  SessionEventExpect *expect = user_data;

  if ((expect->event_id <= 0 || event_id == expect->event_id)
      && g_strcmp0 (session_id, expect->session_id) == 0
      && g_strcmp0 (event, expect->event) == 0
      && g_strcmp0 (from_state, expect->from_state) == 0
      && g_strcmp0 (to_state, expect->to_state) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *role_id;
  const gchar *perm_id;
  guint matches;
} RolePermissionExpect;

typedef struct
{
  const gchar *child_role_id;
  const gchar *parent_role_id;
  guint matches;
} RoleInheritanceExpect;

typedef struct
{
  const gchar *subject_id;
  const gchar *role_id;
  const gchar *scope;
  guint matches;
} RoleMembershipExpect;

typedef struct
{
  const gchar *subject_id;
  const gchar *role_id;
  const gchar *scope;
  const gchar *operation;
  guint matches;
} RoleMembershipEventExpect;

typedef struct
{
  const gchar *id;
  gint64 created_at_us;
  const gchar *subject_id;
  const gchar *action;
  const gchar *resource_id;
  const gchar *deny_reason;
  const gchar *deny_origin;
  const gchar *request_id;
  wyl_decision_t decision;
  guint matches;
} AuditEventExpect;

typedef struct
{
  const gchar *id;
  gint64 created_at_us;
  const gchar *subject_id;
  const gchar *action;
  const gchar *resource_id;
  const gchar *deny_reason;
  const gchar *deny_origin;
  const gchar *request_id;
  wyl_decision_t decision;
  const gchar *state;
  gint64 attempt_count;
  const gchar *last_error;
  guint matches;
} AuditIntentionExpect;

static wyrelog_error_t
role_permission_expect_cb (const gchar *role_id, const gchar *perm_id,
    gpointer user_data)
{
  RolePermissionExpect *expect = user_data;

  if (g_strcmp0 (role_id, expect->role_id) == 0
      && g_strcmp0 (perm_id, expect->perm_id) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
role_inheritance_expect_cb (const gchar *child_role_id,
    const gchar *parent_role_id, gpointer user_data)
{
  RoleInheritanceExpect *expect = user_data;

  if (g_strcmp0 (child_role_id, expect->child_role_id) == 0
      && g_strcmp0 (parent_role_id, expect->parent_role_id) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
role_membership_expect_cb (const gchar *subject_id, const gchar *role_id,
    const gchar *scope, gpointer user_data)
{
  RoleMembershipExpect *expect = user_data;

  if (g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (role_id, expect->role_id) == 0
      && g_strcmp0 (scope, expect->scope) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
role_membership_event_expect_cb (const gchar *subject_id,
    const gchar *role_id, const gchar *scope, const gchar *operation,
    gpointer user_data)
{
  RoleMembershipEventExpect *expect = user_data;

  if (g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (role_id, expect->role_id) == 0
      && g_strcmp0 (scope, expect->scope) == 0
      && g_strcmp0 (operation, expect->operation) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
audit_event_expect_cb (const gchar *id, gint64 created_at_us,
    const gchar *subject_id, const gchar *action, const gchar *resource_id,
    const gchar *deny_reason, const gchar *deny_origin, const gchar *request_id,
    wyl_decision_t decision, gpointer user_data)
{
  AuditEventExpect *expect = user_data;

  if (g_strcmp0 (id, expect->id) == 0
      && created_at_us == expect->created_at_us
      && g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (action, expect->action) == 0
      && g_strcmp0 (resource_id, expect->resource_id) == 0
      && g_strcmp0 (deny_reason, expect->deny_reason) == 0
      && g_strcmp0 (deny_origin, expect->deny_origin) == 0
      && g_strcmp0 (request_id, expect->request_id) == 0
      && decision == expect->decision)
    expect->matches++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
audit_intention_expect_cb (const gchar *id, gint64 created_at_us,
    const gchar *subject_id, const gchar *action, const gchar *resource_id,
    const gchar *deny_reason, const gchar *deny_origin, const gchar *request_id,
    wyl_decision_t decision, const gchar *state, gint64 attempt_count,
    const gchar *last_error, gpointer user_data)
{
  AuditIntentionExpect *expect = user_data;

  if (g_strcmp0 (id, expect->id) == 0
      && created_at_us == expect->created_at_us
      && g_strcmp0 (subject_id, expect->subject_id) == 0
      && g_strcmp0 (action, expect->action) == 0
      && g_strcmp0 (resource_id, expect->resource_id) == 0
      && g_strcmp0 (deny_reason, expect->deny_reason) == 0
      && g_strcmp0 (deny_origin, expect->deny_origin) == 0
      && g_strcmp0 (request_id, expect->request_id) == 0
      && decision == expect->decision
      && g_strcmp0 (state, expect->state) == 0
      && attempt_count == expect->attempt_count
      && g_strcmp0 (last_error, expect->last_error) == 0)
    expect->matches++;
  return WYRELOG_E_OK;
}

static gint
check_store_grants_role_permission (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 40;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 41;
  if (wyl_policy_store_upsert_role (store, "site.test-role", "test role")
      != WYRELOG_E_OK)
    return 42;
  if (wyl_policy_store_upsert_permission (store, "site.test.read", "test read",
      "basic") != WYRELOG_E_OK)
    return 43;
  if (wyl_policy_store_grant_role_permission (store, "site.test-role",
      "site.test.read") != WYRELOG_E_OK)
    return 44;
  if (wyl_policy_store_grant_role_permission (store, "site.test-role",
      "site.test.read") != WYRELOG_E_OK)
    return 45;

  RolePermissionExpect expect = {
    .role_id = "site.test-role",
    .perm_id = "site.test.read",
  };
  if (wyl_policy_store_foreach_role_permission (store,
      role_permission_expect_cb, &expect) != WYRELOG_E_OK)
    return 46;
  if (expect.matches != 1)
    return 47;
  return 0;
}

static gint
check_store_catalog_existence_probes (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 218;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 219;

  gboolean exists = TRUE;
  if (wyl_policy_store_role_exists (store, "wr.missing-role", &exists)
      != WYRELOG_E_OK)
    return 220;
  if (exists)
    return 221;
  if (wyl_policy_store_permission_exists (store, "wr.missing-perm", &exists)
      != WYRELOG_E_OK)
    return 222;
  if (exists)
    return 223;

  if (wyl_policy_store_upsert_role (store, "site.exists-role",
      "exists role") != WYRELOG_E_OK)
    return 224;
  if (wyl_policy_store_upsert_permission (store, "site.exists-perm",
      "exists perm", "basic") != WYRELOG_E_OK)
    return 225;

  if (wyl_policy_store_role_exists (store, "site.exists-role", &exists)
      != WYRELOG_E_OK)
    return 226;
  if (!exists)
    return 227;
  if (wyl_policy_store_permission_exists (store, "site.exists-perm", &exists)
      != WYRELOG_E_OK)
    return 228;
  if (!exists)
    return 229;

  if (wyl_policy_store_role_exists (NULL, "site.exists-role", &exists)
      != WYRELOG_E_INVALID)
    return 230;
  if (wyl_policy_store_permission_exists (store, NULL, &exists)
      != WYRELOG_E_INVALID)
    return 231;
  if (wyl_policy_store_permission_exists (store, "site.exists-perm", NULL)
      != WYRELOG_E_INVALID)
    return 232;
  return 0;
}

static gint
check_store_grants_role_inheritance (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 48;
  {
    wyrelog_error_t _dbg_rc = wyl_policy_store_create_schema (store);
    if (_dbg_rc != WYRELOG_E_OK) {
      g_printerr ("DEBUG inheritance create_schema rc=%d\n", (int) _dbg_rc);
      return 49;
    }
  }
  if (wyl_policy_store_upsert_role (store, "site.child-role", "child role")
      != WYRELOG_E_OK)
    return 58;
  if (wyl_policy_store_upsert_role (store, "site.parent-role", "parent role")
      != WYRELOG_E_OK)
    return 59;
  if (wyl_policy_store_grant_role_inheritance (store, "site.child-role",
      "site.parent-role") != WYRELOG_E_OK)
    return 60;
  if (wyl_policy_store_grant_role_inheritance (store, "site.child-role",
      "site.parent-role") != WYRELOG_E_OK)
    return 61;
  if (wyl_policy_store_upsert_permission (store, "site.inherited.read",
      "inherited read", "basic") != WYRELOG_E_OK)
    return 62;
  if (wyl_policy_store_grant_role_permission (store, "site.parent-role",
      "site.inherited.read") != WYRELOG_E_OK)
    return 63;

  RoleInheritanceExpect expect = {
    .child_role_id = "site.child-role",
    .parent_role_id = "site.parent-role",
  };
  if (wyl_policy_store_foreach_role_inheritance (store,
      role_inheritance_expect_cb, &expect) != WYRELOG_E_OK)
    return 64;
  if (expect.matches != 1)
    return 65;

  RolePermissionExpect permission_expect = {
    .role_id = "site.child-role",
    .perm_id = "site.inherited.read",
  };
  if (wyl_policy_store_foreach_role_permission (store,
      role_permission_expect_cb, &permission_expect) != WYRELOG_E_OK)
    return 66;
  if (permission_expect.matches != 1)
    return 67;
  return 0;
}

static gint
check_store_grants_role_membership (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 68;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 69;
  register_test_human (store, "member-user");
  if (wyl_policy_store_upsert_role (store, "site.member-role", "member role")
      != WYRELOG_E_OK)
    return 70;
  if (wyl_policy_store_grant_role_membership (store, "member-user",
      "site.member-role", "member-scope") != WYRELOG_E_OK)
    return 71;
  if (wyl_policy_store_append_role_membership_event (store, "member-user",
      "site.member-role", "member-scope", "grant") != WYRELOG_E_OK)
    return 100;
  if (wyl_policy_store_grant_role_membership (store, "member-user",
      "site.member-role", "member-scope") != WYRELOG_E_OK)
    return 72;

  RoleMembershipExpect expect = {
    .subject_id = "member-user",
    .role_id = "site.member-role",
    .scope = "member-scope",
  };
  if (wyl_policy_store_foreach_role_membership (store,
      role_membership_expect_cb, &expect) != WYRELOG_E_OK)
    return 73;
  if (expect.matches != 1)
    return 74;
  gboolean exists = FALSE;
  if (wyl_policy_store_role_membership_exists (store, "member-user",
      "site.member-role", "member-scope", &exists) != WYRELOG_E_OK)
    return 101;
  if (!exists)
    return 102;

  RoleMembershipEventExpect event_expect = {
    .subject_id = "member-user",
    .role_id = "site.member-role",
    .scope = "member-scope",
    .operation = "grant",
  };
  if (wyl_policy_store_foreach_role_membership_event (store,
      role_membership_event_expect_cb, &event_expect) != WYRELOG_E_OK)
    return 103;
  if (event_expect.matches != 1)
    return 104;
  if (wyl_policy_store_revoke_role_membership (store, "member-user",
      "site.member-role", "member-scope") != WYRELOG_E_OK)
    return 105;
  if (wyl_policy_store_append_role_membership_event (store, "member-user",
      "site.member-role", "member-scope", "revoke") != WYRELOG_E_OK)
    return 106;
  exists = TRUE;
  if (wyl_policy_store_role_membership_exists (store, "member-user",
      "site.member-role", "member-scope", &exists) != WYRELOG_E_OK)
    return 107;
  if (exists)
    return 108;
  return 0;
}

static gint
check_store_grants_direct_permission (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 60;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 61;
  register_test_human (store, "direct-user");
  if (wyl_policy_store_upsert_permission (store, "site.direct.read",
      "direct read", "basic") != WYRELOG_E_OK)
    return 62;
  if (wyl_policy_store_grant_direct_permission (store, "direct-user",
      "site.direct.read", "direct-scope") != WYRELOG_E_OK)
    return 63;
  if (wyl_policy_store_grant_direct_permission (store, "direct-user",
      "site.direct.read", "direct-scope") != WYRELOG_E_OK)
    return 64;

  gboolean exists = FALSE;
  if (wyl_policy_store_direct_permission_exists (store, "direct-user",
      "site.direct.read", "direct-scope", &exists) != WYRELOG_E_OK)
    return 65;
  if (!exists)
    return 66;
  DirectPermissionExpect expect = {
    .subject_id = "direct-user",
    .perm_id = "site.direct.read",
    .scope = "direct-scope",
  };
  if (wyl_policy_store_foreach_direct_permission (store,
      direct_permission_expect_cb, &expect) != WYRELOG_E_OK)
    return 78;
  if (expect.matches != 1)
    return 79;
  if (wyl_policy_store_revoke_direct_permission (store, "direct-user",
      "site.direct.read", "direct-scope") != WYRELOG_E_OK)
    return 67;
  if (wyl_policy_store_direct_permission_exists (store, "direct-user",
      "site.direct.read", "direct-scope", &exists) != WYRELOG_E_OK)
    return 68;
  if (exists)
    return 69;
  return 0;
}

static gint
check_store_reports_permission_planes (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  wyl_permission_plane_t plane = WYL_PERMISSION_PLANE_LAST_;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 80;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 81;

  if (wyl_policy_store_permission_plane (store, "wr.stream.read", &plane)
      != WYRELOG_E_OK)
    return 82;
  if (plane != WYL_PERMISSION_PLANE_DATA)
    return 83;
  if (g_strcmp0 (wyl_permission_plane_name (plane), "data") != 0)
    return 84;

  if (wyl_policy_store_permission_plane (store, "wr.policy.write", &plane)
      != WYRELOG_E_OK)
    return 85;
  if (plane != WYL_PERMISSION_PLANE_CONTROL)
    return 86;
  if (g_strcmp0 (wyl_permission_plane_name (plane), "control") != 0)
    return 87;

  if (wyl_policy_store_permission_plane (store,
      "wr.svc.read_decision", &plane) != WYRELOG_E_OK)
    return 88;
  if (plane != WYL_PERMISSION_PLANE_DATA)
    return 89;

  if (wyl_policy_store_permission_plane (store, "wr.stream.list", &plane)
      != WYRELOG_E_OK)
    return 108;
  if (plane != WYL_PERMISSION_PLANE_DATA)
    return 109;

  if (wyl_policy_store_permission_plane (store,
      "wr.service_principal.manage", &plane) != WYRELOG_E_OK)
    return 90;
  if (plane != WYL_PERMISSION_PLANE_CONTROL)
    return 91;

  if (wyl_policy_store_permission_plane (store,
      "wr.service_credential.manage", &plane) != WYRELOG_E_OK)
    return 92;
  if (plane != WYL_PERMISSION_PLANE_CONTROL)
    return 93;

  if (wyl_policy_store_permission_plane (store, "site.unknown.read", &plane)
      != WYRELOG_E_OK)
    return 94;
  if (plane != WYL_PERMISSION_PLANE_CONTROL)
    return 95;

  /* A custom permission persisted with class 'basic' must remain control:
   * the mutable class no longer grants data-plane authority (#614). */
  if (wyl_policy_store_upsert_permission (store, "site.custom.basic",
      "custom basic", "basic") != WYRELOG_E_OK)
    return 97;
  if (wyl_policy_store_permission_plane (store, "site.custom.basic", &plane)
      != WYRELOG_E_OK)
    return 98;
  if (plane != WYL_PERMISSION_PLANE_CONTROL)
    return 99;

  /* An allowlisted permission whose persisted class has been tampered must
   * fall back to control: DATA requires the canonical name and class. */
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "UPDATE permissions SET class = 'critical' "
      "WHERE perm_id = 'wr.stream.read';", NULL, NULL, NULL) != SQLITE_OK)
    return 100;
  if (wyl_policy_store_permission_plane (store, "wr.stream.read", &plane)
      != WYRELOG_E_OK)
    return 101;
  if (plane != WYL_PERMISSION_PLANE_CONTROL)
    return 102;

  if (wyl_permission_plane_name (WYL_PERMISSION_PLANE_LAST_) != NULL)
    return 96;
  return 0;
}

static gint
check_store_enforces_service_permission_planes (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  wyl_policy_service_principal_info_t principal = { 0 };
  gboolean eligible = FALSE;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 91;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 92;
  if (wyl_policy_store_create_service_principal (store, "svc:plane:test",
      "plane test", "admin-user", "req-service-plane", &principal)
      != WYRELOG_E_OK)
    return 93;
  wyl_policy_service_principal_info_clear (&principal);

  if (wyl_policy_store_grant_direct_permission (store, "svc:plane:test",
      "wr.stream.read", "svc-scope") != WYRELOG_E_OK)
    return 94;
  if (wyl_policy_store_grant_direct_permission (store, "svc:plane:test",
      "wr.service_principal.manage", "svc-scope") != WYRELOG_E_POLICY)
    return 95;
  if (wyl_policy_store_grant_direct_permission (store, "svc:plane:test",
      "site.unknown.read", "svc-scope") != WYRELOG_E_POLICY)
    return 96;

  if (wyl_policy_store_upsert_role (store, "site.service-role",
      "service role") != WYRELOG_E_OK)
    return 97;
  if (wyl_policy_store_grant_role_permission (store, "site.service-role",
      "wr.stream.read") != WYRELOG_E_OK)
    return 98;
  if (wyl_policy_store_grant_role_membership (store, "svc:plane:test",
      "site.service-role", "svc-scope") != WYRELOG_E_OK)
    return 99;
  if (wyl_policy_store_role_is_service_eligible (store, "site.service-role",
      &eligible) != WYRELOG_E_OK)
    return 100;
  if (!eligible)
    return 101;
  if (wyl_policy_store_grant_role_permission (store, "site.service-role",
      "wr.service_principal.manage") != WYRELOG_E_POLICY)
    return 102;

  if (wyl_policy_store_upsert_role (store, "site.control-role",
      "control role") != WYRELOG_E_OK)
    return 103;
  if (wyl_policy_store_grant_role_permission (store, "site.control-role",
      "wr.service_credential.manage") != WYRELOG_E_OK)
    return 104;
  if (wyl_policy_store_role_is_service_eligible (store, "site.control-role",
      &eligible) != WYRELOG_E_OK)
    return 105;
  if (eligible)
    return 106;
  if (wyl_policy_store_grant_role_membership (store, "svc:plane:test",
      "site.control-role", "svc-scope") != WYRELOG_E_POLICY)
    return 107;

  if (wyl_policy_store_upsert_role (store, "site.control-parent",
      "control parent") != WYRELOG_E_OK)
    return 108;
  if (wyl_policy_store_grant_role_permission (store, "site.control-parent",
      "wr.service_credential.manage") != WYRELOG_E_OK)
    return 109;
  if (wyl_policy_store_upsert_role (store, "site.child-role",
      "child role") != WYRELOG_E_OK)
    return 110;
  if (wyl_policy_store_create_service_principal (store, "svc:plane:child",
      "plane child", "admin-user", "req-service-plane-child",
      &principal) != WYRELOG_E_OK)
    return 111;
  wyl_policy_service_principal_info_clear (&principal);
  if (wyl_policy_store_grant_role_membership (store, "svc:plane:child",
      "site.child-role", "svc-scope") != WYRELOG_E_OK)
    return 112;
  if (wyl_policy_store_grant_role_inheritance (store, "site.child-role",
      "site.control-parent") != WYRELOG_E_POLICY)
    return 113;

  return 0;
}

/* Seed a registered service principal, bypassing the mutation-path guards so
 * we can construct both safe and unsafe effective closures directly, then
 * assert wyl_policy_store_validate_service_permission_closure verdicts. */
static gint
check_store_validates_service_permission_closure (void)
{
  g_autoptr (wyl_policy_store_t) safe_direct = NULL;
  g_autoptr (wyl_policy_store_t) safe_role = NULL;
  g_autoptr (wyl_policy_store_t) bad_direct = NULL;
  g_autoptr (wyl_policy_store_t) bad_role = NULL;
  g_autoptr (wyl_policy_store_t) bad_inherit = NULL;
  wyl_policy_service_principal_info_t principal = { 0 };

  /* Safe: registered service principal holding only an allowlisted direct
   * data-plane permission. */
  if (wyl_policy_store_open (NULL, &safe_direct) != WYRELOG_E_OK)
    return 300;
  if (wyl_policy_store_create_schema (safe_direct) != WYRELOG_E_OK)
    return 301;
  if (wyl_policy_store_create_service_principal (safe_direct,
      "svc:closure:safedirect", "safe direct", "admin-user",
      "req-closure-safe-direct", &principal) != WYRELOG_E_OK)
    return 302;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (safe_direct),
      "INSERT INTO direct_permissions "
      "(subject_id, perm_id, scope, granted_at) VALUES "
      "('svc:closure:safedirect', 'wr.stream.read', 'svc-scope', 0);",
      NULL, NULL, NULL) != SQLITE_OK)
    return 303;
  if (wyl_policy_store_validate_service_permission_closure (safe_direct)
      != WYRELOG_E_OK)
    return 304;

  /* Safe: allowlisted permission reached through a role membership. */
  if (wyl_policy_store_open (NULL, &safe_role) != WYRELOG_E_OK)
    return 305;
  if (wyl_policy_store_create_schema (safe_role) != WYRELOG_E_OK)
    return 306;
  if (wyl_policy_store_create_service_principal (safe_role,
      "svc:closure:saferole", "safe role", "admin-user",
      "req-closure-safe-role", &principal) != WYRELOG_E_OK)
    return 307;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (safe_role),
      "INSERT INTO roles (role_id, role_name) VALUES "
      "  ('closure.safe-role', 'closure safe role');"
      "INSERT INTO role_permissions (role_id, perm_id) VALUES "
      "  ('closure.safe-role', 'wr.stream.list');"
      "INSERT INTO role_memberships (subject_id, role_id, scope) VALUES "
      "  ('svc:closure:saferole', 'closure.safe-role', 'svc-scope');",
      NULL, NULL, NULL) != SQLITE_OK)
    return 308;
  if (wyl_policy_store_validate_service_permission_closure (safe_role)
      != WYRELOG_E_OK)
    return 309;

  /* Unsafe: direct non-allowlisted (control-plane) permission. */
  if (wyl_policy_store_open (NULL, &bad_direct) != WYRELOG_E_OK)
    return 310;
  if (wyl_policy_store_create_schema (bad_direct) != WYRELOG_E_OK)
    return 311;
  if (wyl_policy_store_create_service_principal (bad_direct,
      "svc:closure:baddirect", "bad direct", "admin-user",
      "req-closure-bad-direct", &principal) != WYRELOG_E_OK)
    return 312;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (bad_direct),
      "INSERT INTO direct_permissions "
      "(subject_id, perm_id, scope, granted_at) VALUES "
      "('svc:closure:baddirect', 'wr.service_credential.manage', "
      "'svc-scope', 0);", NULL, NULL, NULL) != SQLITE_OK)
    return 313;
  if (wyl_policy_store_validate_service_permission_closure (bad_direct)
      != WYRELOG_E_POLICY)
    return 314;

  /* Unsafe: control-plane permission via a role the service principal is a
   * direct member of. */
  if (wyl_policy_store_open (NULL, &bad_role) != WYRELOG_E_OK)
    return 315;
  if (wyl_policy_store_create_schema (bad_role) != WYRELOG_E_OK)
    return 316;
  if (wyl_policy_store_create_service_principal (bad_role,
      "svc:closure:badrole", "bad role", "admin-user",
      "req-closure-bad-role", &principal) != WYRELOG_E_OK)
    return 317;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (bad_role),
      "INSERT INTO roles (role_id, role_name) VALUES "
      "  ('closure.bad-role', 'closure bad role');"
      "INSERT INTO role_permissions (role_id, perm_id) VALUES "
      "  ('closure.bad-role', 'wr.service_credential.manage');"
      "INSERT INTO role_memberships (subject_id, role_id, scope) VALUES "
      "  ('svc:closure:badrole', 'closure.bad-role', 'svc-scope');",
      NULL, NULL, NULL) != SQLITE_OK)
    return 318;
  if (wyl_policy_store_validate_service_permission_closure (bad_role)
      != WYRELOG_E_POLICY)
    return 319;

  /* Unsafe: control-plane permission reached only through multi-hop role
   * inheritance (member of child, child -> parent -> grandparent). */
  if (wyl_policy_store_open (NULL, &bad_inherit) != WYRELOG_E_OK)
    return 320;
  if (wyl_policy_store_create_schema (bad_inherit) != WYRELOG_E_OK)
    return 321;
  if (wyl_policy_store_create_service_principal (bad_inherit,
      "svc:closure:badinherit", "bad inherit", "admin-user",
      "req-closure-bad-inherit", &principal) != WYRELOG_E_OK)
    return 322;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (bad_inherit),
      "INSERT INTO roles (role_id, role_name) VALUES "
      "  ('closure.child', 'closure child'),"
      "  ('closure.parent', 'closure parent'),"
      "  ('closure.grand', 'closure grand');"
      "INSERT INTO role_inheritances (child_role_id, parent_role_id) "
      "VALUES ('closure.child', 'closure.parent'),"
      "  ('closure.parent', 'closure.grand');"
      "INSERT INTO role_permissions (role_id, perm_id) VALUES "
      "  ('closure.grand', 'wr.service_credential.manage');"
      "INSERT INTO role_memberships (subject_id, role_id, scope) VALUES "
      "  ('svc:closure:badinherit', 'closure.child', 'svc-scope');",
      NULL, NULL, NULL) != SQLITE_OK)
    return 323;
  if (wyl_policy_store_validate_service_permission_closure (bad_inherit)
      != WYRELOG_E_POLICY)
    return 324;

  return 0;
}

/* Analyze the service permission closure into an ordered removal list and a
 * deterministic store snapshot. Mirrors the validator seeding above, but
 * asserts the concrete REVOKE_DIRECT / REMOVE_MEMBERSHIP removals, the
 * unsafe/dangling tallies, and that the snapshot digest is stable on an
 * unchanged store yet changes after a mutation. */
static gint
check_store_analyzes_service_permission_closure (void)
{
  g_autoptr (wyl_policy_store_t) clean = NULL;
  g_autoptr (wyl_policy_store_t) bad_direct = NULL;
  g_autoptr (wyl_policy_store_t) bad_role = NULL;
  g_autoptr (wyl_policy_store_t) bad_inherit = NULL;
  wyl_policy_service_principal_info_t principal = { 0 };
  WylPolicyPermissionClosureAnalysis analysis = { 0 };
  WylPolicyPermissionClosureRemoval *removal = NULL;

  /* Clean closure: allowlisted direct data-plane permission only. Empty
  * removal list, zero counts, and a well-formed non-zero generation. */
  if (wyl_policy_store_open (NULL, &clean) != WYRELOG_E_OK)
    return 700;
  if (wyl_policy_store_create_schema (clean) != WYRELOG_E_OK)
    return 701;
  if (wyl_policy_store_create_service_principal (clean,
      "svc:closure:clean", "clean", "admin-user",
      "req-closure-clean", &principal) != WYRELOG_E_OK)
    return 702;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (clean),
      "INSERT INTO direct_permissions "
      "(subject_id, perm_id, scope, granted_at) VALUES "
      "('svc:closure:clean', 'wr.stream.read', 'svc-scope', 0);",
      NULL, NULL, NULL) != SQLITE_OK)
    return 703;
  if (wyl_policy_store_analyze_service_permission_closure (clean, &analysis)
      != WYRELOG_E_OK)
    return 704;
  if (analysis.removals == NULL || analysis.removals->len != 0)
    return 705;
  if (analysis.unsafe_permission_count != 0
      || analysis.dangling_subject_count != 0
      || analysis.dangling_role_count != 0)
    return 706;
  if (analysis.generation == 0)
    return 707;

  /* Snapshot determinism: two reads of the unchanged store agree; a mutation
   * changes the digest. */
  guint8 digest_a[32] = { 0 };
  guint8 digest_b[32] = { 0 };
  guint64 gen_a = 0;
  guint64 gen_b = 0;
  if (wyl_policy_store_service_permission_authority_snapshot (clean,
      &gen_a, digest_a) != WYRELOG_E_OK)
    return 708;
  if (wyl_policy_store_service_permission_authority_snapshot (clean,
      &gen_b, digest_b) != WYRELOG_E_OK)
    return 709;
  if (memcmp (digest_a, digest_b, 32) != 0 || gen_a != gen_b)
    return 710;
  if (memcmp (analysis.digest, digest_a, 32) != 0)
    return 711;
  if (sqlite3_exec (wyl_policy_store_get_db (clean),
      "INSERT INTO direct_permissions "
      "(subject_id, perm_id, scope, granted_at) VALUES "
      "('svc:closure:clean', 'wr.stream.list', 'svc-scope', 0);",
      NULL, NULL, NULL) != SQLITE_OK)
    return 712;
  if (wyl_policy_store_service_permission_authority_snapshot (clean,
      &gen_b, digest_b) != WYRELOG_E_OK)
    return 713;
  if (memcmp (digest_a, digest_b, 32) == 0)
    return 714;
  wyl_policy_permission_closure_analysis_clear (&analysis);

  /* Unsafe direct control-plane permission: one REVOKE_DIRECT removal with the
   * exact subject/right/scope and an UNSAFE_PERMISSION reason. */
  if (wyl_policy_store_open (NULL, &bad_direct) != WYRELOG_E_OK)
    return 715;
  if (wyl_policy_store_create_schema (bad_direct) != WYRELOG_E_OK)
    return 716;
  if (wyl_policy_store_create_service_principal (bad_direct,
      "svc:closure:baddirect", "bad direct", "admin-user",
      "req-closure-bad-direct", &principal) != WYRELOG_E_OK)
    return 717;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (bad_direct),
      "INSERT INTO direct_permissions "
      "(subject_id, perm_id, scope, granted_at) VALUES "
      "('svc:closure:baddirect', 'wr.service_credential.manage', "
      "'svc-scope', 0);", NULL, NULL, NULL) != SQLITE_OK)
    return 718;
  if (wyl_policy_store_analyze_service_permission_closure (bad_direct,
      &analysis) != WYRELOG_E_OK)
    return 719;
  if (analysis.removals->len != 1)
    return 720;
  if (analysis.unsafe_permission_count != 1
      || analysis.dangling_subject_count != 0
      || analysis.dangling_role_count != 0)
    return 721;
  removal = g_ptr_array_index (analysis.removals, 0);
  if (removal->action != WYL_POLICY_PERMISSION_CLOSURE_REVOKE_DIRECT)
    return 722;
  if (removal->reason != WYL_POLICY_PERMISSION_CLOSURE_UNSAFE_PERMISSION)
    return 723;
  if (g_strcmp0 (removal->subject_id, "svc:closure:baddirect") != 0)
    return 724;
  if (g_strcmp0 (removal->right_id, "wr.service_credential.manage") != 0)
    return 725;
  if (g_strcmp0 (removal->scope, "svc-scope") != 0)
    return 726;
  wyl_policy_permission_closure_analysis_clear (&analysis);

  /* Unsafe control-plane permission via a direct role membership: one
   * REMOVE_MEMBERSHIP removal keyed by the offending role membership. */
  if (wyl_policy_store_open (NULL, &bad_role) != WYRELOG_E_OK)
    return 727;
  if (wyl_policy_store_create_schema (bad_role) != WYRELOG_E_OK)
    return 728;
  if (wyl_policy_store_create_service_principal (bad_role,
      "svc:closure:badrole", "bad role", "admin-user",
      "req-closure-bad-role", &principal) != WYRELOG_E_OK)
    return 729;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (bad_role),
      "INSERT INTO roles (role_id, role_name) VALUES "
      "  ('closure.bad-role', 'closure bad role');"
      "INSERT INTO role_permissions (role_id, perm_id) VALUES "
      "  ('closure.bad-role', 'wr.service_credential.manage');"
      "INSERT INTO role_memberships (subject_id, role_id, scope) VALUES "
      "  ('svc:closure:badrole', 'closure.bad-role', 'svc-scope');",
      NULL, NULL, NULL) != SQLITE_OK)
    return 730;
  if (wyl_policy_store_analyze_service_permission_closure (bad_role,
      &analysis) != WYRELOG_E_OK)
    return 731;
  if (analysis.removals->len != 1)
    return 732;
  if (analysis.unsafe_permission_count != 1
      || analysis.dangling_subject_count != 0
      || analysis.dangling_role_count != 0)
    return 733;
  removal = g_ptr_array_index (analysis.removals, 0);
  if (removal->action != WYL_POLICY_PERMISSION_CLOSURE_REMOVE_MEMBERSHIP)
    return 734;
  if (removal->reason != WYL_POLICY_PERMISSION_CLOSURE_UNSAFE_PERMISSION)
    return 735;
  if (g_strcmp0 (removal->subject_id, "svc:closure:badrole") != 0)
    return 736;
  if (g_strcmp0 (removal->right_id, "closure.bad-role") != 0)
    return 737;
  if (g_strcmp0 (removal->scope, "svc-scope") != 0)
    return 738;
  wyl_policy_permission_closure_analysis_clear (&analysis);

  /* Unsafe control-plane permission reached only through multi-hop role
   * inheritance: one REMOVE_MEMBERSHIP removal for the child membership. */
  if (wyl_policy_store_open (NULL, &bad_inherit) != WYRELOG_E_OK)
    return 739;
  if (wyl_policy_store_create_schema (bad_inherit) != WYRELOG_E_OK)
    return 740;
  if (wyl_policy_store_create_service_principal (bad_inherit,
      "svc:closure:badinherit", "bad inherit", "admin-user",
      "req-closure-bad-inherit", &principal) != WYRELOG_E_OK)
    return 741;
  wyl_policy_service_principal_info_clear (&principal);
  if (sqlite3_exec (wyl_policy_store_get_db (bad_inherit),
      "INSERT INTO roles (role_id, role_name) VALUES "
      "  ('closure.child', 'closure child'),"
      "  ('closure.parent', 'closure parent'),"
      "  ('closure.grand', 'closure grand');"
      "INSERT INTO role_inheritances (child_role_id, parent_role_id) "
      "VALUES ('closure.child', 'closure.parent'),"
      "  ('closure.parent', 'closure.grand');"
      "INSERT INTO role_permissions (role_id, perm_id) VALUES "
      "  ('closure.grand', 'wr.service_credential.manage');"
      "INSERT INTO role_memberships (subject_id, role_id, scope) VALUES "
      "  ('svc:closure:badinherit', 'closure.child', 'svc-scope');",
      NULL, NULL, NULL) != SQLITE_OK)
    return 742;
  if (wyl_policy_store_analyze_service_permission_closure (bad_inherit,
      &analysis) != WYRELOG_E_OK)
    return 743;
  if (analysis.removals->len != 1)
    return 744;
  if (analysis.unsafe_permission_count != 1
      || analysis.dangling_subject_count != 0
      || analysis.dangling_role_count != 0)
    return 745;
  removal = g_ptr_array_index (analysis.removals, 0);
  if (removal->action != WYL_POLICY_PERMISSION_CLOSURE_REMOVE_MEMBERSHIP)
    return 746;
  if (g_strcmp0 (removal->subject_id, "svc:closure:badinherit") != 0)
    return 747;
  if (g_strcmp0 (removal->right_id, "closure.child") != 0)
    return 748;
  if (g_strcmp0 (removal->scope, "svc-scope") != 0)
    return 749;
  wyl_policy_permission_closure_analysis_clear (&analysis);

  return 0;
}

static gint
check_store_checks_effective_subject_permission (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 233;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 234;
  register_test_human (store, "direct-effective-user");
  register_test_human (store, "role-effective-user");
  if (wyl_policy_store_upsert_permission (store, "site.effective.read",
      "effective read", "basic") != WYRELOG_E_OK)
    return 235;
  if (wyl_policy_store_grant_direct_permission (store, "direct-effective-user",
      "site.effective.read", "effective-scope") != WYRELOG_E_OK)
    return 236;

  gboolean has_permission = FALSE;
  if (wyl_policy_store_subject_has_permission (store, "direct-effective-user",
      "site.effective.read", "effective-scope", &has_permission)
      != WYRELOG_E_OK)
    return 237;
  if (!has_permission)
    return 238;

  if (wyl_policy_store_upsert_role (store, "site.effective-role",
      "effective role") != WYRELOG_E_OK)
    return 239;
  if (wyl_policy_store_grant_role_permission (store, "site.effective-role",
      "site.effective.read") != WYRELOG_E_OK)
    return 240;
  if (wyl_policy_store_grant_role_membership (store, "role-effective-user",
      "site.effective-role", "effective-scope") != WYRELOG_E_OK)
    return 241;

  has_permission = FALSE;
  if (wyl_policy_store_subject_has_permission (store, "role-effective-user",
      "site.effective.read", "effective-scope", &has_permission)
      != WYRELOG_E_OK)
    return 242;
  if (!has_permission)
    return 243;

  has_permission = TRUE;
  if (wyl_policy_store_subject_has_permission (store, "role-effective-user",
      "site.effective.read", "other-scope", &has_permission)
      != WYRELOG_E_OK)
    return 244;
  if (has_permission)
    return 245;
  if (wyl_policy_store_subject_has_permission (store, "role-effective-user",
      "site.effective.read", "effective-scope", NULL)
      != WYRELOG_E_INVALID)
    return 246;
  return 0;
}

static gint
check_role_membership_mutation_rolls_back_on_event_failure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 197;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 198;
  register_test_human (store, "rollback-role-user");
  if (wyl_policy_store_upsert_role (store, "site.rollback-role",
      "rollback role") != WYRELOG_E_OK)
    return 199;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TRIGGER fail_role_membership_event "
      "BEFORE INSERT ON role_membership_events "
      "BEGIN SELECT RAISE(ABORT, 'fail event'); END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 200;

  if (wyl_policy_store_apply_role_membership_mutation (store,
      "rollback-role-user", "site.rollback-role", "rollback-role-scope",
      TRUE) != WYRELOG_E_IO)
    return 201;

  gboolean exists = TRUE;
  if (wyl_policy_store_role_membership_exists (store, "rollback-role-user",
      "site.rollback-role", "rollback-role-scope", &exists)
      != WYRELOG_E_OK)
    return 202;
  if (exists)
    return 203;

  RoleMembershipEventExpect expect = {
    .subject_id = "rollback-role-user",
    .role_id = "site.rollback-role",
    .scope = "rollback-role-scope",
    .operation = "grant",
  };
  if (wyl_policy_store_foreach_role_membership_event (store,
      role_membership_event_expect_cb, &expect) != WYRELOG_E_OK)
    return 204;
  if (expect.matches != 0)
    return 205;
  return 0;
}

static gint
check_role_membership_revoke_rolls_back_on_event_failure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 206;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 207;
  register_test_human (store, "rollback-role-revoke-user");
  if (wyl_policy_store_upsert_role (store, "site.rollback-role-revoke",
      "rollback role revoke") != WYRELOG_E_OK)
    return 208;
  if (wyl_policy_store_grant_role_membership (store,
      "rollback-role-revoke-user", "site.rollback-role-revoke",
      "rollback-role-revoke-scope") != WYRELOG_E_OK)
    return 209;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TRIGGER fail_role_membership_revoke_event "
      "BEFORE INSERT ON role_membership_events "
      "BEGIN SELECT RAISE(ABORT, 'fail event'); END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 210;

  if (wyl_policy_store_apply_role_membership_mutation (store,
      "rollback-role-revoke-user", "site.rollback-role-revoke",
      "rollback-role-revoke-scope", FALSE) != WYRELOG_E_IO)
    return 211;

  gboolean exists = FALSE;
  if (wyl_policy_store_role_membership_exists (store,
      "rollback-role-revoke-user", "site.rollback-role-revoke",
      "rollback-role-revoke-scope", &exists) != WYRELOG_E_OK)
    return 212;
  if (!exists)
    return 213;
  return 0;
}

static gint
check_store_appends_direct_permission_event (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 92;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 93;
  register_test_human (store, "direct-user");
  if (wyl_policy_store_append_direct_permission_event (store, "direct-user",
      "site.direct.read", "direct-scope", "grant") != WYRELOG_E_OK)
    return 94;

  DirectPermissionExpect expect = {
    .subject_id = "direct-user",
    .perm_id = "site.direct.read",
    .scope = "direct-scope",
    .operation = "grant",
  };
  if (wyl_policy_store_foreach_direct_permission_event (store,
      direct_permission_event_expect_cb, &expect) != WYRELOG_E_OK)
    return 95;
  if (expect.matches != 1)
    return 96;
  return 0;
}

static gint
check_direct_permission_mutation_rolls_back_on_event_failure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 180;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 181;
  register_test_human (store, "rollback-user");
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TRIGGER fail_direct_permission_event "
      "BEFORE INSERT ON direct_permission_events "
      "BEGIN SELECT RAISE(ABORT, 'fail event'); END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 182;

  if (wyl_policy_store_apply_direct_permission_mutation (store,
      "rollback-user", "site.rollback-direct", "rollback-scope", TRUE)
      != WYRELOG_E_IO)
    return 183;

  gboolean exists = TRUE;
  if (wyl_policy_store_direct_permission_exists (store, "rollback-user",
      "site.rollback-direct", "rollback-scope", &exists) != WYRELOG_E_OK)
    return 184;
  if (exists)
    return 185;

  DirectPermissionExpect expect = {
    .subject_id = "rollback-user",
    .perm_id = "site.rollback-direct",
    .scope = "rollback-scope",
    .operation = "grant",
  };
  if (wyl_policy_store_foreach_direct_permission_event (store,
      direct_permission_event_expect_cb, &expect) != WYRELOG_E_OK)
    return 186;
  if (expect.matches != 0)
    return 187;

  gboolean permission_exists = FALSE;
  if (wyl_policy_store_table_exists (store, "permissions", &permission_exists)
      != WYRELOG_E_OK || !permission_exists)
    return 188;
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT 1 FROM permissions WHERE perm_id = ?;", -1, &stmt,
      NULL) != SQLITE_OK)
    return 214;
  if (sqlite3_bind_text (stmt, 1, "site.rollback-direct", -1,
      SQLITE_TRANSIENT) != SQLITE_OK) {
    sqlite3_finalize (stmt);
    return 215;
  }
  int step_rc = sqlite3_step (stmt);
  sqlite3_finalize (stmt);
  if (step_rc == SQLITE_ROW)
    return 216;
  if (step_rc != SQLITE_DONE)
    return 217;
  return 0;
}

static gint
check_direct_permission_revoke_rolls_back_on_event_failure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 189;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 190;
  register_test_human (store, "rollback-revoke-user");
  if (wyl_policy_store_upsert_permission (store, "site.rollback-revoke",
      "rollback revoke", "basic") != WYRELOG_E_OK)
    return 191;
  if (wyl_policy_store_grant_direct_permission (store, "rollback-revoke-user",
      "site.rollback-revoke", "rollback-revoke-scope") != WYRELOG_E_OK)
    return 192;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TRIGGER fail_direct_permission_revoke_event "
      "BEFORE INSERT ON direct_permission_events "
      "BEGIN SELECT RAISE(ABORT, 'fail event'); END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 193;

  if (wyl_policy_store_apply_direct_permission_mutation (store,
      "rollback-revoke-user", "site.rollback-revoke",
      "rollback-revoke-scope", FALSE) != WYRELOG_E_IO)
    return 194;

  gboolean exists = FALSE;
  if (wyl_policy_store_direct_permission_exists (store,
      "rollback-revoke-user", "site.rollback-revoke",
      "rollback-revoke-scope", &exists) != WYRELOG_E_OK)
    return 195;
  if (!exists)
    return 196;
  return 0;
}

static gint
check_store_sets_permission_state (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 218;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 219;
  register_test_human (store, "perm-user");
  if (wyl_policy_store_set_permission_state (store, "perm-user",
      "wr.perm.read", "perm-scope", "armed") != WYRELOG_E_OK)
    return 220;
  if (wyl_policy_store_set_permission_state (store, "perm-user",
      "wr.perm.read", "perm-scope", "dormant") != WYRELOG_E_OK)
    return 221;

  gboolean exists = FALSE;
  if (wyl_policy_store_permission_state_exists (store, "perm-user",
      "wr.perm.read", "perm-scope", &exists) != WYRELOG_E_OK)
    return 222;
  if (!exists)
    return 223;
  if (wyl_policy_store_permission_state_exists (store, "perm-user",
      "wr.perm.read", "missing-scope", &exists) != WYRELOG_E_OK)
    return 224;
  if (exists)
    return 225;

  PermissionStateExpect expect = {
    .subject_id = "perm-user",
    .perm_id = "wr.perm.read",
    .scope = "perm-scope",
    .state = "dormant",
  };
  if (wyl_policy_store_foreach_permission_state (store,
      permission_state_expect_cb, &expect) != WYRELOG_E_OK)
    return 226;
  if (expect.matches != 1)
    return 227;
  return 0;
}

static gint
check_store_appends_permission_state_event (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 228;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 229;
  gint64 event_id = -1;
  if (wyl_policy_store_append_permission_state_event (store, "perm-event-user",
      "wr.perm.event", "perm-event-scope", "grant", "dormant", "armed",
      &event_id) != WYRELOG_E_OK)
    return 230;

  PermissionStateEventExpect expect = {
    .event_id = event_id,
    .subject_id = "perm-event-user",
    .perm_id = "wr.perm.event",
    .scope = "perm-event-scope",
    .event = "grant",
    .from_state = "dormant",
    .to_state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &expect) != WYRELOG_E_OK)
    return 231;
  if (expect.matches != 1)
    return 232;
  return 0;
}

static gint
check_store_applies_permission_state_transition (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 238;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 239;
  register_test_human (store, "perm-apply-user");
  register_test_human (store, "perm-trigger-user");

  gint64 grant_event_id = -1;
  if (wyl_policy_store_apply_permission_state_transition (store,
      "perm-apply-user", "wr.perm.apply", "perm-apply-scope", "grant",
      &grant_event_id) != WYRELOG_E_OK)
    return 240;
  if (grant_event_id <= 0)
    return 241;

  PermissionStateExpect state_expect = {
    .subject_id = "perm-apply-user",
    .perm_id = "wr.perm.apply",
    .scope = "perm-apply-scope",
    .state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state (store,
      permission_state_expect_cb, &state_expect) != WYRELOG_E_OK)
    return 242;
  if (state_expect.matches != 1)
    return 243;

  PermissionStateEventExpect grant_expect = {
    .event_id = grant_event_id,
    .subject_id = "perm-apply-user",
    .perm_id = "wr.perm.apply",
    .scope = "perm-apply-scope",
    .event = "grant",
    .from_state = "dormant",
    .to_state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &grant_expect) != WYRELOG_E_OK)
    return 244;
  if (grant_expect.matches != 1)
    return 245;

  gint64 revoke_event_id = -1;
  if (wyl_policy_store_apply_permission_state_transition (store,
      "perm-apply-user", "wr.perm.apply", "perm-apply-scope", "revoke",
      &revoke_event_id) != WYRELOG_E_OK)
    return 246;
  if (revoke_event_id <= grant_event_id)
    return 247;

  PermissionStateExpect dormant_expect = {
    .subject_id = "perm-apply-user",
    .perm_id = "wr.perm.apply",
    .scope = "perm-apply-scope",
    .state = "dormant",
  };
  if (wyl_policy_store_foreach_permission_state (store,
      permission_state_expect_cb, &dormant_expect) != WYRELOG_E_OK)
    return 248;
  if (dormant_expect.matches != 1)
    return 249;

  gint64 trigger_event_id = -1;
  if (wyl_policy_store_apply_permission_state_transition (store,
      "perm-trigger-user", "wr.perm.trigger", "perm-trigger-scope",
      "grant", NULL) != WYRELOG_E_OK)
    return 279;
  if (wyl_policy_store_apply_permission_state_transition (store,
      "perm-trigger-user", "wr.perm.trigger", "perm-trigger-scope",
      "trigger", &trigger_event_id) != WYRELOG_E_OK)
    return 280;
  if (trigger_event_id <= revoke_event_id)
    return 281;

  PermissionStateExpect firing_expect = {
    .subject_id = "perm-trigger-user",
    .perm_id = "wr.perm.trigger",
    .scope = "perm-trigger-scope",
    .state = "firing",
  };
  if (wyl_policy_store_foreach_permission_state (store,
      permission_state_expect_cb, &firing_expect) != WYRELOG_E_OK)
    return 282;
  if (firing_expect.matches != 1)
    return 283;

  PermissionStateEventExpect trigger_expect = {
    .event_id = trigger_event_id,
    .subject_id = "perm-trigger-user",
    .perm_id = "wr.perm.trigger",
    .scope = "perm-trigger-scope",
    .event = "trigger",
    .from_state = "armed",
    .to_state = "firing",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &trigger_expect) != WYRELOG_E_OK)
    return 284;
  if (trigger_expect.matches != 1)
    return 285;
  return 0;
}

static gint
check_store_permission_state_transition_rejects_invalid_edge (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 250;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 251;
  register_test_human (store, "perm-invalid-user");

  gint64 event_id = 77;
  if (wyl_policy_store_apply_permission_state_transition (store,
      "perm-invalid-user", "wr.perm.invalid", "perm-invalid-scope",
      "revoke", &event_id) != WYRELOG_E_POLICY)
    return 252;
  if (event_id != -1)
    return 253;

  gboolean exists = TRUE;
  if (wyl_policy_store_permission_state_exists (store, "perm-invalid-user",
      "wr.perm.invalid", "perm-invalid-scope", &exists) != WYRELOG_E_OK)
    return 254;
  if (exists)
    return 255;

  PermissionStateEventExpect expect = {
    .event_id = -1,
    .subject_id = "perm-invalid-user",
    .perm_id = "wr.perm.invalid",
    .scope = "perm-invalid-scope",
    .event = "revoke",
    .from_state = "dormant",
    .to_state = "dormant",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &expect) != WYRELOG_E_OK)
    return 342;
  if (expect.matches != 0)
    return 257;
  return 0;
}

static gint
check_store_permission_state_transition_rolls_back_event_failure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 258;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 259;
  register_test_human (store, "perm-rollback-user");
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TRIGGER fail_permission_state_event "
      "BEFORE INSERT ON permission_state_events "
      "BEGIN SELECT RAISE(ABORT, 'fail event'); END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 260;

  if (wyl_policy_store_apply_permission_state_transition (store,
      "perm-rollback-user", "wr.perm.rollback", "perm-rollback-scope",
      "grant", NULL) != WYRELOG_E_IO)
    return 261;

  gboolean exists = TRUE;
  if (wyl_policy_store_permission_state_exists (store, "perm-rollback-user",
      "wr.perm.rollback", "perm-rollback-scope", &exists)
      != WYRELOG_E_OK)
    return 262;
  if (exists)
    return 263;
  return 0;
}

static gint
check_store_permission_state_transition_appends_audit (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 264;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 265;
  register_test_human (store, "perm-audit-user");

  gint64 event_id = -1;
  if (wyl_policy_store_apply_permission_state_transition_with_audit (store,
      "perm-audit-user", "wr.perm.audit", "perm-audit-scope", "grant",
      &event_id, "01890c10-2e3f-7000-8000-000000000010", 999,
      "perm-audit-user", "permission_state.grant", "wr.perm.audit",
      "allowed", "permission_state", NULL,
      WYL_DECISION_ALLOW) != WYRELOG_E_OK)
    return 266;
  if (event_id <= 0)
    return 267;

  AuditEventExpect audit_expect = {
    .id = "01890c10-2e3f-7000-8000-000000000010",
    .created_at_us = 999,
    .subject_id = "perm-audit-user",
    .action = "permission_state.grant",
    .resource_id = "wr.perm.audit",
    .deny_reason = "allowed",
    .deny_origin = "permission_state",
    .decision = WYL_DECISION_ALLOW,
  };
  if (wyl_policy_store_foreach_audit_event (store, audit_event_expect_cb,
      &audit_expect) != WYRELOG_E_OK)
    return 268;
  if (audit_expect.matches != 1)
    return 269;
  return 0;
}

static gint
check_store_permission_state_transition_rolls_back_audit_failure (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 270;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 271;
  register_test_human (store, "perm-audit-rollback-user");
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TRIGGER fail_permission_state_audit "
      "BEFORE INSERT ON audit_events "
      "BEGIN SELECT RAISE(ABORT, 'fail audit'); END;",
      NULL, NULL, NULL) != SQLITE_OK)
    return 272;

  gint64 event_id = 99;
  if (wyl_policy_store_apply_permission_state_transition_with_audit (store,
      "perm-audit-rollback-user", "wr.perm.audit.rollback",
      "perm-audit-rollback-scope", "grant", &event_id,
      "01890c10-2e3f-7000-8000-000000000011", 1000,
      "perm-audit-rollback-user", "permission_state.grant",
      "wr.perm.audit.rollback", "allowed", "permission_state",
      NULL, WYL_DECISION_ALLOW) != WYRELOG_E_IO)
    return 273;
  if (event_id != -1)
    return 274;

  gboolean exists = TRUE;
  if (wyl_policy_store_permission_state_exists (store,
      "perm-audit-rollback-user", "wr.perm.audit.rollback",
      "perm-audit-rollback-scope", &exists) != WYRELOG_E_OK)
    return 275;
  if (exists)
    return 276;

  PermissionStateEventExpect event_expect = {
    .subject_id = "perm-audit-rollback-user",
    .perm_id = "wr.perm.audit.rollback",
    .scope = "perm-audit-rollback-scope",
    .event = "grant",
    .from_state = "dormant",
    .to_state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &event_expect) != WYRELOG_E_OK)
    return 277;
  if (event_expect.matches != 0)
    return 278;
  return 0;
}

static gint
check_store_permission_state_transition_rejects_invalid_audit (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 286;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 287;
  register_test_human (store, "perm-bad-audit-user");

  gint64 event_id = 101;
  if (wyl_policy_store_apply_permission_state_transition_with_audit (store,
      "perm-bad-audit-user", "wr.perm.bad.audit",
      "perm-bad-audit-scope", "grant", &event_id, "not-a-wyl-id", 1000,
      "perm-bad-audit-user", "permission_state.grant",
      "wr.perm.bad.audit", "allowed", "permission_state",
      NULL, WYL_DECISION_ALLOW) != WYRELOG_E_INVALID)
    return 288;
  if (event_id != -1)
    return 289;

  gboolean exists = TRUE;
  if (wyl_policy_store_permission_state_exists (store, "perm-bad-audit-user",
      "wr.perm.bad.audit", "perm-bad-audit-scope", &exists)
      != WYRELOG_E_OK)
    return 290;
  if (exists)
    return 291;

  PermissionStateEventExpect event_expect = {
    .subject_id = "perm-bad-audit-user",
    .perm_id = "wr.perm.bad.audit",
    .scope = "perm-bad-audit-scope",
    .event = "grant",
    .from_state = "dormant",
    .to_state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &event_expect) != WYRELOG_E_OK)
    return 292;
  if (event_expect.matches != 0)
    return 293;
  return 0;
}

static gint
check_store_permission_state_transition_rolls_back_audit_conflict (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  static const gchar *id = "01890c10-2e3f-7000-8000-000000000012";

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 294;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 295;
  register_test_human (store, "perm-audit-conflict-user");
  if (wyl_policy_store_append_audit_event (store, id, 1001,
      "existing-audit-user", "existing.action", "existing-resource",
      NULL, NULL, WYL_DECISION_ALLOW) != WYRELOG_E_OK)
    return 296;

  gint64 event_id = 102;
  if (wyl_policy_store_apply_permission_state_transition_with_audit (store,
      "perm-audit-conflict-user", "wr.perm.audit.conflict",
      "perm-audit-conflict-scope", "grant", &event_id, id, 1001,
      "perm-audit-conflict-user", "permission_state.grant",
      "wr.perm.audit.conflict", "allowed", "permission_state",
      NULL, WYL_DECISION_ALLOW) != WYRELOG_E_POLICY)
    return 297;
  if (event_id != -1)
    return 298;

  gboolean exists = TRUE;
  if (wyl_policy_store_permission_state_exists (store,
      "perm-audit-conflict-user", "wr.perm.audit.conflict",
      "perm-audit-conflict-scope", &exists) != WYRELOG_E_OK)
    return 299;
  if (exists)
    return 300;

  PermissionStateEventExpect event_expect = {
    .subject_id = "perm-audit-conflict-user",
    .perm_id = "wr.perm.audit.conflict",
    .scope = "perm-audit-conflict-scope",
    .event = "grant",
    .from_state = "dormant",
    .to_state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &event_expect) != WYRELOG_E_OK)
    return 301;
  if (event_expect.matches != 0)
    return 302;

  AuditEventExpect audit_expect = {
    .id = id,
    .created_at_us = 1001,
    .subject_id = "existing-audit-user",
    .action = "existing.action",
    .resource_id = "existing-resource",
    .decision = WYL_DECISION_ALLOW,
  };
  if (wyl_policy_store_foreach_audit_event (store, audit_event_expect_cb,
      &audit_expect) != WYRELOG_E_OK)
    return 303;
  if (audit_expect.matches != 1)
    return 304;
  return 0;
}

static gint
check_store_sets_principal_state (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 80;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 81;
  if (wyl_policy_store_set_principal_state (store, "principal-user",
      "mfa_required") != WYRELOG_E_OK)
    return 82;
  if (wyl_policy_store_set_principal_state (store, "principal-user",
      "authenticated") != WYRELOG_E_OK)
    return 83;

  PrincipalStateExpect expect = {
    .subject_id = "principal-user",
    .state = "authenticated",
  };
  if (wyl_policy_store_foreach_principal_state (store,
      principal_state_expect_cb, &expect) != WYRELOG_E_OK)
    return 84;
  if (expect.matches != 1)
    return 85;
  return 0;
}

static gint
check_store_get_principal_state_round_trip (void)
{
  /* Commit-5: forward flag from architect.  The new public accessor
   * wyl_policy_store_get_principal_state replaces the historical
   * foreach-based two-step lookup in daemon/http.c.  This test
   * exercises: (a) the missing-row branch returns out_found=FALSE with
   * *out_state=NULL, (b) the row-present branch round-trips state, and
   * (c) the helper rejects NULL pointers without touching the store. */
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1500;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1501;

  /* Missing row: out_found=FALSE, *out_state=NULL, return OK. */
  g_autofree gchar *missing = (gchar *) 0x1;    /* deliberate sentinel */
  gboolean found = TRUE;
  if (wyl_policy_store_get_principal_state (store, "no-such-subject",
      &missing, &found) != WYRELOG_E_OK)
    return 1502;
  if (found)
    return 1503;
  if (missing != NULL)
    return 1504;

  /* Row present: round-trip a value via the existing set_principal_state. */
  if (wyl_policy_store_set_principal_state (store, "subject-A",
      "mfa_required") != WYRELOG_E_OK)
    return 1505;
  g_autofree gchar *state_a = NULL;
  gboolean found_a = FALSE;
  if (wyl_policy_store_get_principal_state (store, "subject-A", &state_a,
      &found_a) != WYRELOG_E_OK)
    return 1506;
  if (!found_a)
    return 1507;
  if (g_strcmp0 (state_a, "mfa_required") != 0)
    return 1508;

  /* Updated row: re-read picks up the new value. */
  if (wyl_policy_store_set_principal_state (store, "subject-A",
      "authenticated") != WYRELOG_E_OK)
    return 1509;
  g_clear_pointer (&state_a, g_free);
  if (wyl_policy_store_get_principal_state (store, "subject-A", &state_a,
      &found_a) != WYRELOG_E_OK)
    return 1510;
  if (!found_a)
    return 1511;
  if (g_strcmp0 (state_a, "authenticated") != 0)
    return 1512;

  /* NULL-input shape check. */
  if (wyl_policy_store_get_principal_state (NULL, "subject-A", &state_a,
      &found_a) != WYRELOG_E_INVALID)
    return 1513;
  if (wyl_policy_store_get_principal_state (store, NULL, &state_a,
      &found_a) != WYRELOG_E_INVALID)
    return 1514;
  if (wyl_policy_store_get_principal_state (store, "subject-A", NULL,
      &found_a) != WYRELOG_E_INVALID)
    return 1515;
  if (wyl_policy_store_get_principal_state (store, "subject-A", &state_a,
      NULL) != WYRELOG_E_INVALID)
    return 1516;
  return 0;
}

static gint
check_store_apply_principal_failure_increments_counter (void)
{
  /* Commit-5: each call increments the failure counter atomically.
   * Below the |threshold| the row stays in mfa_required; locked_at
   * remains NULL (surfaced as INT64_MIN). */
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1520;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1521;
  if (wyl_policy_store_set_principal_state (store, "lockout.below",
      "mfa_required") != WYRELOG_E_OK)
    return 1522;

  for (gint64 expected = 1; expected <= 4; expected++) {
    g_autofree gchar *st = NULL;
    gint64 count = -1;
    gint64 locked_at = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.below",
        5, 100000, &st, &count, &locked_at, NULL) != WYRELOG_E_OK)
      return 1523;
    if (g_strcmp0 (st, "mfa_required") != 0)
      return 1524;
    if (count != expected)
      return 1525;
    if (locked_at != G_MININT64)
      return 1526;
  }
  return 0;
}

static gint
check_store_apply_principal_failure_transitions_to_locked (void)
{
  /* Threshold hit on the 5th call: state moves to locked, locked_at is
   * the |now_secs| passed in, and the counter equals the threshold. */
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1530;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1531;
  if (wyl_policy_store_set_principal_state (store, "lockout.cross",
      "mfa_required") != WYRELOG_E_OK)
    return 1532;

  gint64 final_locked_at = 0;
  for (gint64 i = 1; i <= 5; i++) {
    g_autofree gchar *st = NULL;
    gint64 count = -1;
    gint64 locked_at = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.cross",
        5, 200000 + i, &st, &count, &locked_at, NULL) != WYRELOG_E_OK)
      return 1533;
    if (i < 5) {
      if (g_strcmp0 (st, "mfa_required") != 0)
        return 1534;
      if (locked_at != G_MININT64)
        return 1535;
    } else {
      if (g_strcmp0 (st, "locked") != 0)
        return 1544;
      if (count != 5)
        return 1537;
      if (locked_at != 200000 + 5)
        return 1538;
      final_locked_at = locked_at;
    }
  }

  /* Reload the row via the new public accessor: still locked, same
   * counter, same locked_at.  The persistence guarantee is verified by
   * walking the row through a separate read. */
  g_autofree gchar *st = NULL;
  gint64 count = -1;
  gint64 locked_at = -1;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lockout.cross", &st,
      &count, &locked_at, &found) != WYRELOG_E_OK)
    return 1539;
  if (!found)
    return 1540;
  if (g_strcmp0 (st, "locked") != 0)
    return 1541;
  if (count != 5)
    return 1542;
  if (locked_at != final_locked_at)
    return 1543;
  return 0;
}

static gint
check_store_apply_principal_failure_survives_reopen (void)
{
  /* Critic-flagged invariant: lockout state durable across daemon
   * restart.  Drive 5 failures, close the store, reopen, assert state
   * is still locked with locked_at preserved.  Uses an encrypted store
   * on disk so the reopen actually touches the same SQLite file. */
  g_autofree gchar *root = g_dir_make_tmp ("wyl-store-lockout-XXXXXX", NULL);
  if (root == NULL)
    return 1550;
  g_autofree gchar *db_path = g_build_filename (root, "policy-store.db", NULL);
  gint rc_inner = 0;

  /* Phase 1: open, populate. */
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    wyl_policy_store_open_options_t opts = {
      .path = db_path,
      .require_encrypted = FALSE,
    };
    if (wyl_policy_store_open_with_options (&opts, &store) != WYRELOG_E_OK) {
      rc_inner = 1551;
      goto cleanup;
    }
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK) {
      rc_inner = 1552;
      goto cleanup;
    }
    if (wyl_policy_store_set_principal_state (store, "lockout.persist",
        "mfa_required") != WYRELOG_E_OK) {
      rc_inner = 1553;
      goto cleanup;
    }
    for (gint64 i = 1; i <= 5; i++) {
      g_autofree gchar *st = NULL;
      gint64 count = -1;
      gint64 locked_at = 0;
      if (wyl_policy_store_apply_principal_failure (store, "lockout.persist",
          5, 300000 + i, &st, &count, &locked_at, NULL) != WYRELOG_E_OK) {
        rc_inner = 1554;
        goto cleanup;
      }
    }
  }

  /* Phase 2: reopen, assert lockout is still present. */
  {
    g_autoptr (wyl_policy_store_t) store2 = NULL;
    wyl_policy_store_open_options_t opts = {
      .path = db_path,
      .require_encrypted = FALSE,
    };
    if (wyl_policy_store_open_with_options (&opts, &store2) != WYRELOG_E_OK) {
      rc_inner = 1555;
      goto cleanup;
    }
    g_autofree gchar *st = NULL;
    gint64 count = -1;
    gint64 locked_at = 0;
    gboolean found = FALSE;
    if (wyl_policy_store_get_principal_lock_info (store2, "lockout.persist",
        &st, &count, &locked_at, &found) != WYRELOG_E_OK) {
      rc_inner = 1556;
      goto cleanup;
    }
    if (!found || g_strcmp0 (st, "locked") != 0 || count != 5
        || locked_at != 300000 + 5) {
      rc_inner = 1557;
      goto cleanup;
    }
  }

cleanup:
  (void) g_unlink (db_path);
  (void) g_rmdir (root);
  return rc_inner;
}

static gint
check_store_reset_principal_failure_counter (void)
{
  /* On a successful TOTP verify the validator resets the counter and
   * clears locked_at; this helper exercises that primitive directly. */
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1560;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1561;
  if (wyl_policy_store_set_principal_state (store, "lockout.reset",
      "mfa_required") != WYRELOG_E_OK)
    return 1562;

  /* Bump the counter to 4 (below threshold). */
  for (gint64 i = 1; i <= 4; i++) {
    g_autofree gchar *st = NULL;
    gint64 c = 0;
    gint64 l = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.reset",
        5, 400000 + i, &st, &c, &l, NULL) != WYRELOG_E_OK)
      return 1563;
  }

  /* Reset; counter must be 0, locked_at NULL (INT64_MIN). */
  if (wyl_policy_store_reset_principal_failure_counter (store,
      "lockout.reset") != WYRELOG_E_OK)
    return 1564;
  g_autofree gchar *st = NULL;
  gint64 count = -1;
  gint64 locked_at = -1;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lockout.reset", &st,
      &count, &locked_at, &found) != WYRELOG_E_OK)
    return 1565;
  if (!found || count != 0 || locked_at != G_MININT64)
    return 1566;

  /* A subsequent failure restarts the counter at 1. */
  g_autofree gchar *st2 = NULL;
  gint64 c2 = 0;
  gint64 l2 = 0;
  if (wyl_policy_store_apply_principal_failure (store, "lockout.reset", 5,
      500000, &st2, &c2, &l2, NULL) != WYRELOG_E_OK)
    return 1567;
  if (c2 != 1 || g_strcmp0 (st2, "mfa_required") != 0)
    return 1568;
  return 0;
}

static gint
check_store_apply_principal_failure_sequential_race (void)
{
  /* Critic-flagged read-modify-write race: 5 sequential failures must
   * end at counter=5 with the row in LOCKED state, and any further
   * FAILED_ATTEMPT against the LOCKED row must be refused with
   * WYRELOG_E_POLICY without bumping the counter or locked_at (the
   * commit-5 iteration LOW #2 defensive guard).  Concurrent threads
   * are not exercised here because the daemon serialises mutations on
   * the policy store's single sqlite connection via the existing
   * SAVEPOINT primitive (which is composed inside apply_principal_failure).
   * The atomicity guarantee we lock down here is: each call observes
   * the durable counter from the prior call, no "AT MOST one locks"
   * regression where a stale read leaves the row stuck below threshold. */
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1580;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1581;
  if (wyl_policy_store_set_principal_state (store, "lockout.race",
      "mfa_required") != WYRELOG_E_OK)
    return 1582;

  /* Five successful failures, threshold cross on the fifth. */
  for (gint i = 0; i < 5; i++) {
    g_autofree gchar *st = NULL;
    gint64 c = 0;
    gint64 l = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.race",
        5, 700000 + i, &st, &c, &l, NULL) != WYRELOG_E_OK)
      return 1583;
  }

  /* Sixth call against the LOCKED row: must return WYRELOG_E_POLICY,
   * counter/locked_at unchanged. */
  {
    g_autofree gchar *st = NULL;
    gint64 c = 0;
    gint64 l = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.race",
        5, 700100, &st, &c, &l, NULL) != WYRELOG_E_POLICY)
      return 1589;
  }

  g_autofree gchar *st = NULL;
  gint64 count = -1;
  gint64 locked_at = -1;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lockout.race", &st,
      &count, &locked_at, &found) != WYRELOG_E_OK)
    return 1584;
  if (!found)
    return 1585;
  /* Counter is pinned at the threshold value (5) once the row is
   * LOCKED; the sixth call did NOT bump anything. */
  if (count != 5)
    return 1586;
  if (g_strcmp0 (st, "locked") != 0)
    return 1587;
  if (locked_at == G_MININT64)
    return 1588;
  return 0;
}

static gint
check_store_apply_principal_unlock (void)
{
  /* LOCKED -> UNVERIFIED atomic transition: state moves to unverified,
   * locked_at and counter both clear, and a principal_event row of
   * shape (subject, 'unlock', 'locked', 'unverified') is appended. */
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1570;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1571;
  if (wyl_policy_store_set_principal_state (store, "lockout.unlock",
      "mfa_required") != WYRELOG_E_OK)
    return 1572;
  for (gint64 i = 1; i <= 5; i++) {
    g_autofree gchar *st = NULL;
    gint64 c = 0;
    gint64 l = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.unlock",
        5, 600000 + i, &st, &c, &l, NULL) != WYRELOG_E_OK)
      return 1573;
  }
  if (wyl_policy_store_apply_principal_unlock (store, "lockout.unlock", NULL,
      NULL) != WYRELOG_E_OK)
    return 1574;
  g_autofree gchar *st = NULL;
  gint64 count = -1;
  gint64 locked_at = -1;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lockout.unlock", &st,
      &count, &locked_at, &found) != WYRELOG_E_OK)
    return 1575;
  if (!found || g_strcmp0 (st, "unverified") != 0 || count != 0
      || locked_at != G_MININT64)
    return 1576;
  return 0;
}

/* Issue #331 commit 5 iteration (LOW #2): apply_principal_failure
 * MUST refuse to extend a lockout when the row is already LOCKED.  The
 * validator's lockout gate prevents this in production, but the helper
 * is library-internal and future callers (e.g. wyctl in commit 6)
 * must not be able to bump locked_at or the counter by re-driving
 * FAILED_ATTEMPT against a LOCKED row.  The helper returns
 * WYRELOG_E_POLICY, leaves locked_at and the counter untouched, and
 * emits no extra principal_event row. */
static gint
check_store_apply_principal_failure_refuses_already_locked (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1580;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1581;
  if (wyl_policy_store_set_principal_state (store, "lockout.relock",
      "mfa_required") != WYRELOG_E_OK)
    return 1582;

  /* Drive the subject across the 5-failure threshold to LOCKED. */
  for (gint64 i = 1; i <= 5; i++) {
    g_autofree gchar *st = NULL;
    gint64 c = 0;
    gint64 l = 0;
    if (wyl_policy_store_apply_principal_failure (store, "lockout.relock",
        5, 700000 + i, &st, &c, &l, NULL) != WYRELOG_E_OK)
      return 1583;
  }

  /* Capture the original locked_at + counter for the post-condition. */
  g_autofree gchar *st_before = NULL;
  gint64 count_before = -1;
  gint64 locked_at_before = -1;
  gboolean found_before = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lockout.relock",
      &st_before, &count_before, &locked_at_before, &found_before)
      != WYRELOG_E_OK)
    return 1584;
  if (!found_before || g_strcmp0 (st_before, "locked") != 0
      || count_before != 5 || locked_at_before != 700005)
    return 1585;

  /* Count the principal_event rows once before the second-LOCK attempt
   * so we can prove no new event was appended. */
  gint events_before = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM principal_events "
      "WHERE subject_id = 'lockout.relock';", &events_before) != 0)
    return 1586;

  /* Re-drive FAILED_ATTEMPT against the already-LOCKED row with a
   * later wallclock so a buggy implementation that overwrote locked_at
   * would be detectable. */
  g_autofree gchar *st_attempt = NULL;
  gint64 c_attempt = 0;
  gint64 l_attempt = 0;
  wyrelog_error_t relock_rc =
      wyl_policy_store_apply_principal_failure (store, "lockout.relock", 5,
          800000, &st_attempt, &c_attempt, &l_attempt, NULL);
  if (relock_rc != WYRELOG_E_POLICY)
    return 1587;
  /* Out-params on the refuse path should not leak partial state. */
  if (st_attempt != NULL || c_attempt != 0 || l_attempt != G_MININT64)
    return 1588;

  /* The persisted row must be unchanged: same state, same counter,
   * same locked_at - the second FAILED_ATTEMPT did NOT bump anything. */
  g_autofree gchar *st_after = NULL;
  gint64 count_after = -1;
  gint64 locked_at_after = -1;
  gboolean found_after = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lockout.relock",
      &st_after, &count_after, &locked_at_after, &found_after)
      != WYRELOG_E_OK)
    return 1589;
  if (!found_after || g_strcmp0 (st_after, "locked") != 0
      || count_after != count_before || locked_at_after != locked_at_before)
    return 1590;

  /* No additional principal_event row should have been emitted. */
  gint events_after = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM principal_events "
      "WHERE subject_id = 'lockout.relock';", &events_after) != 0)
    return 1591;
  if (events_after != events_before)
    return 1592;

  return 0;
}

/* Issue #752: apply_principal_failure refuses to run against any observed
 * state other than mfa_required (no row, or authenticated). */
static gint
check_store_apply_principal_failure_requires_mfa_required (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1594;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1595;

  /* No row at all: refuse, no materialisation. */
  g_autofree gchar *st = NULL;
  gint64 c = 0, l = 0;
  if (wyl_policy_store_apply_principal_failure (store, "fail.norow", 5, 100,
      &st, &c, &l, NULL) != WYRELOG_E_POLICY)
    return 1596;
  gboolean found = TRUE;
  g_autofree gchar *probe = NULL;
  if (wyl_policy_store_get_principal_state (store, "fail.norow", &probe,
      &found) != WYRELOG_E_OK || found)
    return 1597;

  /* Authenticated row: refuse, leave it authenticated. */
  if (wyl_policy_store_set_principal_state (store, "fail.auth",
      "authenticated") != WYRELOG_E_OK)
    return 1598;
  g_autofree gchar *st2 = NULL;
  gint64 c2 = 0, l2 = 0;
  if (wyl_policy_store_apply_principal_failure (store, "fail.auth", 5, 100,
      &st2, &c2, &l2, NULL) != WYRELOG_E_POLICY)
    return 1599;
  g_autofree gchar *after = NULL;
  gboolean f2 = FALSE;
  if (wyl_policy_store_get_principal_state (store, "fail.auth", &after, &f2)
      != WYRELOG_E_OK || !f2 || g_strcmp0 (after, "authenticated") != 0)
    return 1590;
  return 0;
}

/* Issue #752: the subject-global CAS transition drives each legal FSM edge,
 * appends exactly one principal_fired event, and reports from/to/rowid. */
static gint
check_store_apply_principal_transition_legal_edges (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1600;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1601;

  /* No row: login_ok materialises mfa_required (observed UNVERIFIED). */
  wyl_principal_state_t from = WYL_PRINCIPAL_STATE_LAST_;
  wyl_principal_state_t to = WYL_PRINCIPAL_STATE_LAST_;
  gboolean moved = FALSE;
  gint64 ev1 = -1;
  if (wyl_policy_store_apply_principal_transition (store, "fsm.user",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 1000, &from, &to, &moved, &ev1)
      != WYRELOG_E_OK)
    return 1602;
  if (!moved || from != WYL_PRINCIPAL_STATE_UNVERIFIED
      || to != WYL_PRINCIPAL_STATE_MFA_REQUIRED || ev1 <= 0)
    return 1603;

  /* mfa_required --mfa_ok--> authenticated, resetting the counter. */
  gint64 ev2 = -1;
  if (wyl_policy_store_apply_principal_transition (store, "fsm.user",
      WYL_PRINCIPAL_EVENT_MFA_OK, 5, 1001, &from, &to, &moved, &ev2)
      != WYRELOG_E_OK)
    return 1604;
  if (!moved || from != WYL_PRINCIPAL_STATE_MFA_REQUIRED
      || to != WYL_PRINCIPAL_STATE_AUTHENTICATED || ev2 <= ev1)
    return 1605;

  /* authenticated --revoke--> revoked (terminal). */
  gint64 ev3 = -1;
  if (wyl_policy_store_apply_principal_transition (store, "fsm.user",
      WYL_PRINCIPAL_EVENT_REVOKE, 5, 1002, &from, &to, &moved, &ev3)
      != WYRELOG_E_OK)
    return 1606;
  if (!moved || from != WYL_PRINCIPAL_STATE_AUTHENTICATED
      || to != WYL_PRINCIPAL_STATE_REVOKED)
    return 1607;

  /* Exactly three principal_fired rows for this subject. */
  gint events = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM principal_events "
      "WHERE subject_id = 'fsm.user';", &events) != 0)
    return 1608;
  if (events != 3)
    return 1609;

  /* login_skip_mfa from a fresh subject with no row lands authenticated. */
  gint64 ev4 = -1;
  if (wyl_policy_store_apply_principal_transition (store, "fsm.skip",
      WYL_PRINCIPAL_EVENT_LOGIN_SKIP_MFA, 5, 1003, &from, &to, &moved,
      &ev4) != WYRELOG_E_OK)
    return 1610;
  if (!moved || from != WYL_PRINCIPAL_STATE_UNVERIFIED
      || to != WYL_PRINCIPAL_STATE_AUTHENTICATED)
    return 1611;
  return 0;
}

/* Issue #1011: logout and a fresh login are not evidence of TOTP possession,
 * so neither transition may erase the subject's durable failure count. */
static gint
check_store_principal_failures_survive_logout_and_login (void)
{
  g_autofree gchar *root = g_dir_make_tmp ("wyl-store-mfa-logout-XXXXXX",
          NULL);
  if (root == NULL)
    return 1750;
  g_autofree gchar *db_path = g_build_filename (root, "policy-store.db", NULL);
  wyl_policy_store_open_options_t opts = {
    .path = db_path,
    .require_encrypted = FALSE,
  };
  gint result = 0;
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_autofree gchar *state = NULL;
  gint64 count = -1;
  gint64 locked_at = 0;
  gboolean found = FALSE;
  if (wyl_policy_store_open_with_options (&opts, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK) {
    result = 1751;
    goto cleanup;
  }

  gboolean moved = FALSE;
  if (wyl_policy_store_apply_principal_transition (store, "mfa.logout.victim",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 1000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved) {
    result = 1752;
    goto cleanup;
  }
  if (wyl_policy_store_apply_principal_transition (store,
      "mfa.logout.bystander", WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 1000,
      NULL, NULL, &moved, NULL) != WYRELOG_E_OK || !moved) {
    result = 1753;
    goto cleanup;
  }

  for (gint64 i = 1; i <= 4; i++) {
    g_autofree gchar *state = NULL;
    gint64 count = -1;
    gint64 locked_at = 0;
    if (wyl_policy_store_apply_principal_failure (store, "mfa.logout.victim",
        5, 2000 + i, &state, &count, &locked_at, NULL) != WYRELOG_E_OK
        || g_strcmp0 (state, "mfa_required") != 0 || count != i
        || locked_at != G_MININT64) {
      result = 1754;
      goto cleanup;
    }
  }

  if (wyl_policy_store_apply_principal_transition (store, "mfa.logout.victim",
      WYL_PRINCIPAL_EVENT_LOGOUT, 5, 3000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved) {
    result = 1755;
    goto cleanup;
  }
  if (wyl_policy_store_get_principal_lock_info (store, "mfa.logout.victim",
      &state, &count, &locked_at, &found) != WYRELOG_E_OK || !found
      || g_strcmp0 (state, "unverified") != 0 || count != 4
      || locked_at != G_MININT64) {
    result = 1756;
    goto cleanup;
  }

  if (wyl_policy_store_apply_principal_transition (store, "mfa.logout.victim",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 4000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved) {
    result = 1757;
    goto cleanup;
  }
  g_clear_pointer (&state, g_free);
  if (wyl_policy_store_get_principal_lock_info (store, "mfa.logout.victim",
      &state, &count, &locked_at, &found) != WYRELOG_E_OK || !found
      || g_strcmp0 (state, "mfa_required") != 0 || count != 4) {
    result = 1758;
    goto cleanup;
  }
  g_clear_pointer (&state, g_free);
  if (wyl_policy_store_get_principal_lock_info (store, "mfa.logout.bystander",
      &state, &count, &locked_at, &found) != WYRELOG_E_OK || !found
      || g_strcmp0 (state, "mfa_required") != 0 || count != 0) {
    result = 1759;
    goto cleanup;
  }

  /* The counter remains durable across the same file-backed close/reopen. */
  g_clear_pointer (&store, wyl_policy_store_close);
  if (wyl_policy_store_open_with_options (&opts, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK) {
    result = 1760;
    goto cleanup;
  }
  g_clear_pointer (&state, g_free);
  if (wyl_policy_store_get_principal_lock_info (store, "mfa.logout.victim",
      &state, &count, &locked_at, &found) != WYRELOG_E_OK || !found
      || g_strcmp0 (state, "mfa_required") != 0 || count != 4) {
    result = 1761;
    goto cleanup;
  }

  /* A real MFA_OK edge is still allowed to clear the accumulated failures. */
  if (wyl_policy_store_apply_principal_transition (store, "mfa.logout.victim",
      WYL_PRINCIPAL_EVENT_MFA_OK, 5, 5000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved) {
    result = 1762;
    goto cleanup;
  }
  g_clear_pointer (&state, g_free);
  if (wyl_policy_store_get_principal_lock_info (store, "mfa.logout.victim",
      &state, &count, &locked_at, &found) != WYRELOG_E_OK || !found
      || g_strcmp0 (state, "authenticated") != 0 || count != 0
      || locked_at != G_MININT64)
    result = 1763;

cleanup:
  g_clear_pointer (&store, wyl_policy_store_close);
  (void) g_unlink (db_path);
  (void) g_rmdir (root);
  return result;
}

/* Issue #752: an illegal edge and a raced-away wrong-from-state are both
 * clean no-ops (E_OK, transitioned=FALSE) that append no phantom event. */
static gint
check_store_apply_principal_transition_illegal_noop (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1620;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1621;

  /* mfa_ok with no row: observed UNVERIFIED has no MFA_OK edge -> no-op. */
  wyl_principal_state_t from = WYL_PRINCIPAL_STATE_LAST_;
  wyl_principal_state_t to = WYL_PRINCIPAL_STATE_LAST_;
  gboolean moved = TRUE;
  if (wyl_policy_store_apply_principal_transition (store, "fsm.illegal",
      WYL_PRINCIPAL_EVENT_MFA_OK, 5, 2000, &from, &to, &moved, NULL)
      != WYRELOG_E_OK)
    return 1622;
  if (moved || from != WYL_PRINCIPAL_STATE_UNVERIFIED
      || to != WYL_PRINCIPAL_STATE_UNVERIFIED)
    return 1623;

  /* Drive to authenticated, then a second login_ok is illegal from there
   * (single-active): a no-op that appends nothing. */
  if (wyl_policy_store_apply_principal_transition (store, "fsm.illegal",
      WYL_PRINCIPAL_EVENT_LOGIN_SKIP_MFA, 5, 2001, NULL, NULL, &moved,
      NULL) != WYRELOG_E_OK || !moved)
    return 1624;
  moved = TRUE;
  if (wyl_policy_store_apply_principal_transition (store, "fsm.illegal",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 2002, &from, &to, &moved, NULL)
      != WYRELOG_E_OK)
    return 1625;
  if (moved || from != WYL_PRINCIPAL_STATE_AUTHENTICATED
      || to != WYL_PRINCIPAL_STATE_AUTHENTICATED)
    return 1626;

  /* Only the one authenticating transition emitted an event. */
  gint events = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM principal_events "
      "WHERE subject_id = 'fsm.illegal';", &events) != 0)
    return 1627;
  if (events != 1)
    return 1628;

  /* FAILED_ATTEMPT is refused here (counter logic lives elsewhere). */
  if (wyl_policy_store_apply_principal_transition (store, "fsm.illegal",
      WYL_PRINCIPAL_EVENT_FAILED_ATTEMPT, 5, 2003, NULL, NULL, &moved,
      NULL) != WYRELOG_E_INVALID)
    return 1629;
  return 0;
}

/* Issue #752: LOCK reaches locked from both mfa_required and authenticated,
 * and the resulting row always satisfies the #753 invariant
 * (count>=1 && locked_at NOT NULL). */
static gint
check_store_apply_principal_transition_lock_invariant (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1640;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1641;

  /* Lock from mfa_required (counter already >=1). */
  gboolean moved = FALSE;
  if (wyl_policy_store_apply_principal_transition (store, "lock.mfa",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 3000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1642;
  if (wyl_policy_store_apply_principal_transition (store, "lock.mfa",
      WYL_PRINCIPAL_EVENT_LOCK, 5, 3001, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1643;
  g_autofree gchar *st = NULL;
  gint64 count = -1;
  gint64 locked_at = -1;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lock.mfa", &st,
      &count, &locked_at, &found) != WYRELOG_E_OK)
    return 1644;
  if (!found || g_strcmp0 (st, "locked") != 0 || count < 1 || locked_at != 3001)
    return 1645;

  /* Lock from authenticated (counter is 0 there): the invariant must still
   * hold - count is floored to 1 and locked_at is set. */
  if (wyl_policy_store_apply_principal_transition (store, "lock.auth",
      WYL_PRINCIPAL_EVENT_LOGIN_SKIP_MFA, 5, 3010, NULL, NULL, &moved,
      NULL) != WYRELOG_E_OK || !moved)
    return 1646;
  if (wyl_policy_store_apply_principal_transition (store, "lock.auth",
      WYL_PRINCIPAL_EVENT_LOCK, 5, 3011, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1647;
  g_autofree gchar *st2 = NULL;
  gint64 count2 = -1;
  gint64 locked_at2 = -1;
  gboolean found2 = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lock.auth", &st2,
      &count2, &locked_at2, &found2) != WYRELOG_E_OK)
    return 1648;
  if (!found2 || g_strcmp0 (st2, "locked") != 0 || count2 < 1
      || locked_at2 != 3011)
    return 1649;
  return 0;
}

/* Issue #752: the derived authentication epoch is the greatest event_id
 * with to_state='authenticated', and it strictly increases across a full
 * auth -> lock -> unlock -> re-auth cycle so post-re-auth authority is
 * distinguishable from pre-lock authority. */
static gint
check_store_principal_authn_epoch_monotonic (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1660;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1661;

  /* Never authenticated: no epoch. */
  gint64 epoch = -1;
  gboolean found = TRUE;
  if (wyl_policy_store_get_principal_authn_epoch (store, "epoch.user", &epoch,
      &found) != WYRELOG_E_OK)
    return 1662;
  if (found || epoch != 0)
    return 1663;

  /* login_ok -> mfa_ok: first authenticated epoch. */
  gboolean moved = FALSE;
  if (wyl_policy_store_apply_principal_transition (store, "epoch.user",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 4000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1664;
  gint64 first_auth_ev = -1;
  if (wyl_policy_store_apply_principal_transition (store, "epoch.user",
      WYL_PRINCIPAL_EVENT_MFA_OK, 5, 4001, NULL, NULL, &moved,
      &first_auth_ev) != WYRELOG_E_OK || !moved)
    return 1665;
  if (wyl_policy_store_get_principal_authn_epoch (store, "epoch.user", &epoch,
      &found) != WYRELOG_E_OK)
    return 1666;
  if (!found || epoch != first_auth_ev)
    return 1667;

  /* lock -> unlock -> login_ok -> mfa_ok: a new, strictly greater epoch. */
  if (wyl_policy_store_apply_principal_transition (store, "epoch.user",
      WYL_PRINCIPAL_EVENT_LOCK, 5, 4002, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1668;
  if (wyl_policy_store_apply_principal_transition (store, "epoch.user",
      WYL_PRINCIPAL_EVENT_UNLOCK, 5, 4003, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1669;
  if (wyl_policy_store_apply_principal_transition (store, "epoch.user",
      WYL_PRINCIPAL_EVENT_LOGIN_OK, 5, 4004, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1670;
  gint64 second_auth_ev = -1;
  if (wyl_policy_store_apply_principal_transition (store, "epoch.user",
      WYL_PRINCIPAL_EVENT_MFA_OK, 5, 4005, NULL, NULL, &moved,
      &second_auth_ev) != WYRELOG_E_OK || !moved)
    return 1671;
  if (wyl_policy_store_get_principal_authn_epoch (store, "epoch.user", &epoch,
      &found) != WYRELOG_E_OK)
    return 1672;
  if (!found || epoch != second_auth_ev || second_auth_ev <= first_auth_ev)
    return 1673;
  return 0;
}

/* Issue #752: the login precedence CAS resolves the ratified single-active
 * table - unverified => STARTED (1 event), mfa_required => attach (0),
 * authenticated => idempotent (0), revoked => reject (0). */
static gint
check_store_apply_principal_login_precedence (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1700;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1701;

  /* Fresh subject, normal login: STARTED -> mfa_required, one event. */
  wyl_principal_login_outcome_t outcome = WYL_PRINCIPAL_LOGIN_REVOKED;
  wyl_principal_state_t from = WYL_PRINCIPAL_STATE_LAST_;
  wyl_principal_state_t to = WYL_PRINCIPAL_STATE_LAST_;
  gint64 evs[2] = { -1, -1 };
  gint n = -1;
  if (wyl_policy_store_apply_principal_login (store, "login.user", FALSE, 900,
      1000, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1702;
  if (outcome != WYL_PRINCIPAL_LOGIN_STARTED
      || from != WYL_PRINCIPAL_STATE_UNVERIFIED
      || to != WYL_PRINCIPAL_STATE_MFA_REQUIRED || n != 1 || evs[0] <= 0)
    return 1703;

  /* Second login on the mfa_required subject: attach, no event. */
  if (wyl_policy_store_apply_principal_login (store, "login.user", FALSE, 900,
      1001, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1704;
  if (outcome != WYL_PRINCIPAL_LOGIN_ATTACHED_MFA_PENDING
      || from != WYL_PRINCIPAL_STATE_MFA_REQUIRED
      || to != WYL_PRINCIPAL_STATE_MFA_REQUIRED || n != 0)
    return 1705;

  /* Drive to authenticated; a login is then idempotent, no event. */
  gboolean moved = FALSE;
  if (wyl_policy_store_apply_principal_transition (store, "login.user",
      WYL_PRINCIPAL_EVENT_MFA_OK, 5, 1002, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1706;
  if (wyl_policy_store_apply_principal_login (store, "login.user", FALSE, 900,
      1003, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1707;
  if (outcome != WYL_PRINCIPAL_LOGIN_ALREADY_AUTHENTICATED
      || from != WYL_PRINCIPAL_STATE_AUTHENTICATED
      || to != WYL_PRINCIPAL_STATE_AUTHENTICATED || n != 0)
    return 1708;

  /* Exactly two principal events for the subject (login_ok, mfa_ok). */
  gint events = 0;
  if (count_rows (store, "SELECT COUNT(*) FROM principal_events "
      "WHERE subject_id = 'login.user';", &events) != 0)
    return 1709;
  if (events != 2)
    return 1710;

  /* Fresh subject, skip-MFA login: STARTED straight to authenticated. */
  if (wyl_policy_store_apply_principal_login (store, "login.skip", TRUE, 900,
      1004, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1711;
  if (outcome != WYL_PRINCIPAL_LOGIN_STARTED
      || from != WYL_PRINCIPAL_STATE_UNVERIFIED
      || to != WYL_PRINCIPAL_STATE_AUTHENTICATED || n != 1)
    return 1712;

  /* Revoked subject: typed reject, no event. */
  if (wyl_policy_store_apply_principal_transition (store, "login.skip",
      WYL_PRINCIPAL_EVENT_REVOKE, 5, 1005, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1713;
  if (wyl_policy_store_apply_principal_login (store, "login.skip", FALSE, 900,
      1006, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1714;
  if (outcome != WYL_PRINCIPAL_LOGIN_REVOKED
      || from != WYL_PRINCIPAL_STATE_REVOKED || n != 0)
    return 1715;
  return 0;
}

/* Issue #752: login on a locked subject folds the time-based auto-unlock -
 * not-elapsed is a typed LOCKED reject with no event; elapsed unlocks and
 * logs in atomically as two events (unlock, then login), and a skip-MFA
 * elapsed unlock lands authenticated with a fresh authn epoch. */
static gint
check_store_apply_principal_login_folded_unlock (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1720;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1721;

  /* Drive to mfa_required then LOCK with locked_at = 1000. */
  gboolean moved = FALSE;
  if (wyl_policy_store_apply_principal_login (store, "lock.user", FALSE, 900,
      500, NULL, NULL, NULL, NULL, NULL) != WYRELOG_E_OK)
    return 1722;
  if (wyl_policy_store_apply_principal_transition (store, "lock.user",
      WYL_PRINCIPAL_EVENT_LOCK, 5, 1000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1723;

  /* Not elapsed (now < 1000 + 900): typed LOCKED reject, no event. */
  wyl_principal_login_outcome_t outcome = WYL_PRINCIPAL_LOGIN_STARTED;
  wyl_principal_state_t from = WYL_PRINCIPAL_STATE_LAST_;
  wyl_principal_state_t to = WYL_PRINCIPAL_STATE_LAST_;
  gint64 evs[2] = { -1, -1 };
  gint n = -1;
  if (wyl_policy_store_apply_principal_login (store, "lock.user", FALSE, 900,
      1899, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1724;
  if (outcome != WYL_PRINCIPAL_LOGIN_LOCKED
      || from != WYL_PRINCIPAL_STATE_LOCKED
      || to != WYL_PRINCIPAL_STATE_LOCKED || n != 0)
    return 1725;

  /* Elapsed (now >= 1900): folded unlock + login, two events. */
  if (wyl_policy_store_apply_principal_login (store, "lock.user", FALSE, 900,
      1900, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1726;
  if (outcome != WYL_PRINCIPAL_LOGIN_UNLOCKED_STARTED
      || from != WYL_PRINCIPAL_STATE_LOCKED
      || to != WYL_PRINCIPAL_STATE_MFA_REQUIRED || n != 2
      || evs[0] <= 0 || evs[1] <= evs[0])
    return 1727;

  /* The two returned event ids are exactly unlock (locked->unverified) then
   * login_ok (unverified->mfa_required), in that order. */
  g_autofree gchar *unlock_sql =
      g_strdup_printf ("SELECT COUNT(*) FROM principal_events "
          "WHERE event_id = %" G_GINT64_FORMAT " AND subject_id = 'lock.user' "
          "AND event = 'unlock' AND from_state = 'locked' "
          "AND to_state = 'unverified';", evs[0]);
  gint unlock_rows = 0;
  if (count_rows (store, unlock_sql, &unlock_rows) != 0 || unlock_rows != 1)
    return 1728;
  g_autofree gchar *login_sql =
      g_strdup_printf ("SELECT COUNT(*) FROM principal_events "
          "WHERE event_id = %" G_GINT64_FORMAT " AND subject_id = 'lock.user' "
          "AND event = 'login_ok' AND from_state = 'unverified' "
          "AND to_state = 'mfa_required';", evs[1]);
  gint login_rows = 0;
  if (count_rows (store, login_sql, &login_rows) != 0 || login_rows != 1)
    return 1729;

  g_autofree gchar *lock_state = NULL;
  gint64 lock_count = -1;
  gint64 lock_time = 0;
  gboolean lock_found = FALSE;
  if (wyl_policy_store_get_principal_lock_info (store, "lock.user",
      &lock_state, &lock_count, &lock_time, &lock_found) != WYRELOG_E_OK
      || !lock_found || g_strcmp0 (lock_state, "mfa_required") != 0
      || lock_count != 0 || lock_time != G_MININT64)
    return 1735;

  /* Skip-MFA elapsed unlock lands authenticated with a fresh epoch. */
  if (wyl_policy_store_apply_principal_transition (store, "lock.skip",
      WYL_PRINCIPAL_EVENT_LOGIN_SKIP_MFA, 5, 100, NULL, NULL, &moved,
      NULL) != WYRELOG_E_OK || !moved)
    return 1730;
  if (wyl_policy_store_apply_principal_transition (store, "lock.skip",
      WYL_PRINCIPAL_EVENT_LOCK, 5, 2000, NULL, NULL, &moved, NULL)
      != WYRELOG_E_OK || !moved)
    return 1731;
  if (wyl_policy_store_apply_principal_login (store, "lock.skip", TRUE, 900,
      2900, &outcome, &from, &to, evs, &n) != WYRELOG_E_OK)
    return 1732;
  if (outcome != WYL_PRINCIPAL_LOGIN_UNLOCKED_STARTED
      || to != WYL_PRINCIPAL_STATE_AUTHENTICATED || n != 2)
    return 1733;
  gint64 epoch = -1;
  gboolean found = FALSE;
  if (wyl_policy_store_get_principal_authn_epoch (store, "lock.skip", &epoch,
      &found) != WYRELOG_E_OK || !found || epoch != evs[1])
    return 1734;
  return 0;
}

/* Issue #331 commit 5 iteration (LOW #4): legacy-schema migration.
 * A pre-#331-commit-5 store has principal_states with three columns
 * (subject_id, state, updated_at) - no failed_attempt_count, no
 * locked_at.  On reopen, create_schema's PRAGMA table_info / ALTER
 * TABLE ADD COLUMN block must back-fill the new columns idempotently,
 * preserving the existing rows' subject_id / state / updated_at and
 * defaulting the new columns to (0, NULL). */
static gint
check_store_principal_states_legacy_schema_migration (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *tmpdir =
      g_dir_make_tmp ("wyl-policy-ps-legacy-XXXXXX", &error);
  if (tmpdir == NULL)
    return 1600;
  g_autofree gchar *store_path =
      g_build_filename (tmpdir, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (tmpdir, "policy.key", NULL);
  if (!write_policy_key (key_path, 17))
    return 1601;

  /* Phase A: stand up the store with the full modern schema, then
   * mutate principal_states down to the legacy three-column shape and
   * insert a hand-rolled legacy row.  We drop and recreate the table
   * to model a store written by a pre-#331-commit-5 binary. */
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 1602;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 1603;
    if (sqlite3_exec (wyl_policy_store_get_db (store),
        "DROP TABLE principal_states;"
        "CREATE TABLE principal_states ("
        "  subject_id TEXT PRIMARY KEY,"
        "  state TEXT NOT NULL,"
        "  updated_at INTEGER"
        ");"
        "INSERT INTO principal_states (subject_id, state, updated_at) "
        "  VALUES ('legacy.user', 'mfa_required', 1234567);",
        NULL, NULL, NULL) != SQLITE_OK)
      return 1604;
  }

  /* Phase B: reopen; create_schema's ALTER TABLE ADD COLUMN block
   * should back-fill failed_attempt_count and locked_at on the
   * existing row without disturbing the columns that were already
   * there. */
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 1605;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 1606;

    /* The new columns must be present and defaulted to (0, NULL) on
    * the migrated row.  Use the lock_info accessor so we exercise
    * the same SELECT path that the validator uses in production. */
    g_autofree gchar *st = NULL;
    gint64 count = -1;
    gint64 locked_at = -1;
    gboolean found = FALSE;
    if (wyl_policy_store_get_principal_lock_info (store, "legacy.user",
        &st, &count, &locked_at, &found) != WYRELOG_E_OK)
      return 1607;
    if (!found)
      return 1608;
    if (g_strcmp0 (st, "mfa_required") != 0)
      return 1609;
    if (count != 0)
      return 1610;
    if (locked_at != G_MININT64)
      return 1611;

    /* Cross-check updated_at preservation via a raw SELECT - the
     * lock_info accessor does not expose it. */
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
        "SELECT updated_at FROM principal_states "
        "WHERE subject_id = 'legacy.user';", -1, &stmt, NULL)
        != SQLITE_OK)
      return 1612;
    if (sqlite3_step (stmt) != SQLITE_ROW) {
      sqlite3_finalize (stmt);
      return 1613;
    }
    gint64 updated_at = sqlite3_column_int64 (stmt, 0);
    sqlite3_finalize (stmt);
    if (updated_at != 1234567)
      return 1614;
  }

  (void) g_remove (store_path);
  (void) g_remove (key_path);
  (void) g_rmdir (tmpdir);
  return 0;
}

/* Issue #753: forward-only validation of the durable human-principal
 * domain (principal_states, principal_events).  Table-driven coverage
 * of the reject/accept surface.  The single most important row is the
 * NON-LOCKED-with-stale-nonzero-count ACCEPT case: the state writer
 * wyl_policy_store_set_principal_state rewrites only `state`, leaving
 * a prior lockout's failed_attempt_count/locked_at behind, so a login
 * after a lockout re-arm legitimately produces such a row.  A reverse
 * biconditional would reject it and regress every post-lockout login. */
static gint
check_store_validate_principal_domain (void)
{
  check_tenant_seal_capacity ();
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 1620;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 1621;
  sqlite3 *db = wyl_policy_store_get_db (store);

  static const struct
  {
    const gchar *insert;
    wyrelog_error_t expect;
  } state_cases[] = {
    /* REJECT: unknown state literal. */
    {"INSERT INTO principal_states VALUES('s','bogus',1,0,NULL);",
     WYRELOG_E_POLICY},
    /* REJECT: negative/corrupt counter. */
    {"INSERT INTO principal_states VALUES('s','mfa_required',1,-1,NULL);",
     WYRELOG_E_POLICY},
    /* REJECT: counter at G_MAXINT64 would overflow on a later +1. */
    {"INSERT INTO principal_states "
     "VALUES('s','mfa_required',1,9223372036854775807,NULL);",
     WYRELOG_E_POLICY},
    /* REJECT: locked row with count=0 (forward lock invariant). */
    {"INSERT INTO principal_states VALUES('s','locked',1,0,100);",
     WYRELOG_E_POLICY},
    /* REJECT: locked row with NULL locked_at (forward lock invariant). */
    {"INSERT INTO principal_states VALUES('s','locked',1,3,NULL);",
     WYRELOG_E_POLICY},
    /* ACCEPT: every valid state literal. */
    {"INSERT INTO principal_states VALUES('s','unverified',1,0,NULL);",
     WYRELOG_E_OK},
    {"INSERT INTO principal_states VALUES('s','mfa_required',1,0,NULL);",
     WYRELOG_E_OK},
    {"INSERT INTO principal_states VALUES('s','authenticated',1,0,NULL);",
     WYRELOG_E_OK},
    {"INSERT INTO principal_states VALUES('s','locked',1,1,100);",
     WYRELOG_E_OK},
    {"INSERT INTO principal_states VALUES('s','revoked',1,0,NULL);",
     WYRELOG_E_OK},
    /* ACCEPT (forward-only key case): NON-LOCKED rows carrying a stale
     * nonzero counter and a stale locked_at MUST be accepted. */
    {"INSERT INTO principal_states VALUES('s','mfa_required',1,5,12345);",
     WYRELOG_E_OK},
    {"INSERT INTO principal_states VALUES('s','authenticated',1,4,999);",
     WYRELOG_E_OK},
    {"INSERT INTO principal_states VALUES('s','unverified',1,2,777);",
     WYRELOG_E_OK},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (state_cases); i++) {
    if (sqlite3_exec (db, "DELETE FROM principal_states;", NULL, NULL, NULL)
        != SQLITE_OK)
      return 1622;
    if (sqlite3_exec (db, state_cases[i].insert, NULL, NULL, NULL) != SQLITE_OK)
      return 1623;
    if (wyl_policy_store_validate_principal_domain (store)
        != state_cases[i].expect)
      return 1700 + (gint) i;
  }
  if (sqlite3_exec (db, "DELETE FROM principal_states;", NULL, NULL, NULL)
      != SQLITE_OK)
    return 1624;

  /* All eight defined transitions land together and must be accepted. */
  if (sqlite3_exec (db,
      "INSERT INTO principal_events"
      "(subject_id,event,from_state,to_state,created_at) VALUES"
      "('s','login_ok','unverified','mfa_required',1),"
      "('s','login_skip_mfa','unverified','authenticated',1),"
      "('s','mfa_ok','mfa_required','authenticated',1),"
      "('s','failed_attempt','mfa_required','mfa_required',1),"
      "('s','lock','mfa_required','locked',1),"
      "('s','lock','authenticated','locked',1),"
      "('s','revoke','authenticated','revoked',1),"
      "('s','unlock','locked','unverified',1);", NULL, NULL, NULL)
      != SQLITE_OK)
    return 1625;
  if (wyl_policy_store_validate_principal_domain (store) != WYRELOG_E_OK)
    return 1626;

  static const char *const bad_events[] = {
    /* undefined (from,event,to) tuple - event valid but no such edge */
    "INSERT INTO principal_events"
    "(subject_id,event,from_state,to_state,created_at) "
    "VALUES('s','mfa_ok','unverified','authenticated',1);",
    /* defined edge but wrong to_state */
    "INSERT INTO principal_events"
    "(subject_id,event,from_state,to_state,created_at) "
    "VALUES('s','lock','mfa_required','revoked',1);",
    /* unknown event literal */
    "INSERT INTO principal_events"
    "(subject_id,event,from_state,to_state,created_at) "
    "VALUES('s','explode','mfa_required','locked',1);",
    /* unknown from_state literal */
    "INSERT INTO principal_events"
    "(subject_id,event,from_state,to_state,created_at) "
    "VALUES('s','lock','bogus','locked',1);",
    /* unknown to_state literal */
    "INSERT INTO principal_events"
    "(subject_id,event,from_state,to_state,created_at) "
    "VALUES('s','lock','mfa_required','bogus',1);",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (bad_events); i++) {
    if (sqlite3_exec (db, "DELETE FROM principal_events;", NULL, NULL, NULL)
        != SQLITE_OK)
      return 1627;
    if (sqlite3_exec (db, bad_events[i], NULL, NULL, NULL) != SQLITE_OK)
      return 1628;
    if (wyl_policy_store_validate_principal_domain (store) != WYRELOG_E_POLICY)
      return 1720 + (gint) i;
  }

  return 0;
}

/* Issue #753: a pre-lockout store (valid rows, three-column
 * principal_states) round-trips through the open-time migration:
 * create_schema back-fills the lockout columns and the principal-domain
 * validator accepts every migrated row with no drift. */
static gint
check_store_validate_principal_domain_legacy_roundtrip (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *tmpdir =
      g_dir_make_tmp ("wyl-policy-pd-legacy-XXXXXX", &error);
  if (tmpdir == NULL)
    return 1640;
  g_autofree gchar *store_path =
      g_build_filename (tmpdir, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (tmpdir, "policy.key", NULL);
  if (!write_policy_key (key_path, 23))
    return 1641;

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 1642;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 1643;
    /* Model a pre-lockout binary: three-column principal_states with a
     * spread of valid states, no lockout columns. */
    if (sqlite3_exec (wyl_policy_store_get_db (store),
        "DROP TABLE principal_states;"
        "CREATE TABLE principal_states ("
        "  subject_id TEXT PRIMARY KEY,"
        "  state TEXT NOT NULL,"
        "  updated_at INTEGER"
        ");"
        "INSERT INTO principal_states VALUES('legacy.a','unverified',10);"
        "INSERT INTO principal_states VALUES('legacy.b','mfa_required',11);"
        "INSERT INTO principal_states"
        "  VALUES('legacy.c','authenticated',12);",
        NULL, NULL, NULL) != SQLITE_OK)
      return 1644;
  }

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 1645;
    /* create_schema migrates and (via validate_snapshot at the tail)
    * would reject any invalid row; a clean legacy store succeeds. */
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 1646;
    if (wyl_policy_store_validate_principal_domain (store) != WYRELOG_E_OK)
      return 1647;
    /* No drift: the three rows survive with their states intact and the
     * back-filled columns default to (0, NULL). */
    g_autofree gchar *st = NULL;
    gint64 count = -1;
    gint64 locked_at = -1;
    gboolean found = FALSE;
    if (wyl_policy_store_get_principal_lock_info (store, "legacy.b",
        &st, &count, &locked_at, &found) != WYRELOG_E_OK)
      return 1648;
    if (!found || g_strcmp0 (st, "mfa_required") != 0 || count != 0
        || locked_at != G_MININT64)
      return 1649;
  }

  (void) g_remove (store_path);
  (void) g_remove (key_path);
  (void) g_rmdir (tmpdir);
  return 0;
}

/* Issue #753: a legacy store carrying an invalid principal row fails
 * closed at open time (create_schema returns E_POLICY); the store never
 * repairs the row or invents authority for it. */
static gint
check_store_validate_principal_domain_open_time_reject (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *tmpdir =
      g_dir_make_tmp ("wyl-policy-pd-reject-XXXXXX", &error);
  if (tmpdir == NULL)
    return 1660;
  g_autofree gchar *store_path =
      g_build_filename (tmpdir, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (tmpdir, "policy.key", NULL);
  if (!write_policy_key (key_path, 29))
    return 1661;

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 1662;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 1663;
    /* Seed a durable row that violates the forward lock invariant:
     * LOCKED with counter=0 and NULL locked_at. */
    if (sqlite3_exec (wyl_policy_store_get_db (store),
        "INSERT INTO principal_states "
        "VALUES('corrupt.user','locked',7,0,NULL);",
        NULL, NULL, NULL) != SQLITE_OK)
      return 1664;
  }

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 1665;
    /* Fail-closed at open: create_schema runs the principal-domain
     * validation and refuses to bring the invalid store online. */
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_POLICY)
      return 1666;
  }

  (void) g_remove (store_path);
  (void) g_remove (key_path);
  (void) g_rmdir (tmpdir);
  return 0;
}

static gint
check_store_sets_session_state (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 86;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 87;
  if (wyl_policy_store_set_session_state (store, "session/1", "active")
      != WYRELOG_E_OK)
    return 88;
  if (wyl_policy_store_set_session_state (store, "session/1", "closed")
      != WYRELOG_E_OK)
    return 89;

  SessionStateExpect expect = {
    .session_id = "session/1",
    .state = "closed",
  };
  if (wyl_policy_store_foreach_session_state (store,
      session_state_expect_cb, &expect) != WYRELOG_E_OK)
    return 90;
  if (expect.matches != 1)
    return 91;
  return 0;
}

static gint
check_store_appends_principal_event (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 92;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 93;
  gint64 event_id = -1;
  if (wyl_policy_store_append_principal_event (store, "principal-user",
      "login_skip_mfa", "unverified", "authenticated", &event_id)
      != WYRELOG_E_OK)
    return 94;

  PrincipalEventExpect expect = {
    .event_id = event_id,
    .subject_id = "principal-user",
    .event = "login_skip_mfa",
    .from_state = "unverified",
    .to_state = "authenticated",
  };
  if (wyl_policy_store_foreach_principal_event (store,
      principal_event_expect_cb, &expect) != WYRELOG_E_OK)
    return 95;
  if (expect.matches != 1)
    return 96;
  return 0;
}

static gint
check_store_appends_session_event (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 97;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 98;
  gint64 event_id = -1;
  if (wyl_policy_store_append_session_event (store, "session/1",
      "elevate_grant", "active", "elevated", &event_id) != WYRELOG_E_OK)
    return 99;

  SessionEventExpect expect = {
    .event_id = event_id,
    .session_id = "session/1",
    .event = "elevate_grant",
    .from_state = "active",
    .to_state = "elevated",
  };
  if (wyl_policy_store_foreach_session_event (store, session_event_expect_cb,
      &expect) != WYRELOG_E_OK)
    return 100;
  if (expect.matches != 1)
    return 101;
  return 0;
}

static gint
check_store_distinguishes_duplicate_events (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 102;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 103;
  gint64 principal_first = -1;
  gint64 principal_second = -1;
  if (wyl_policy_store_append_principal_event (store, "principal-dup",
      "login_ok", "unverified", "mfa_required", &principal_first)
      != WYRELOG_E_OK)
    return 104;
  if (wyl_policy_store_append_principal_event (store, "principal-dup",
      "login_ok", "unverified", "mfa_required", &principal_second)
      != WYRELOG_E_OK)
    return 105;
  if (principal_first <= 0 || principal_second <= principal_first)
    return 106;

  PrincipalEventExpect principal_expect = {
    .subject_id = "principal-dup",
    .event = "login_ok",
    .from_state = "unverified",
    .to_state = "mfa_required",
  };
  if (wyl_policy_store_foreach_principal_event (store,
      principal_event_expect_cb, &principal_expect) != WYRELOG_E_OK)
    return 107;
  if (principal_expect.matches != 2)
    return 108;

  gint64 session_first = -1;
  gint64 session_second = -1;
  if (wyl_policy_store_append_session_event (store, "session-dup",
      "elevate_grant", "active", "elevated", &session_first)
      != WYRELOG_E_OK)
    return 109;
  if (wyl_policy_store_append_session_event (store, "session-dup",
      "elevate_grant", "active", "elevated", &session_second)
      != WYRELOG_E_OK)
    return 110;
  if (session_first <= 0 || session_second <= session_first)
    return 111;

  SessionEventExpect session_expect = {
    .session_id = "session-dup",
    .event = "elevate_grant",
    .from_state = "active",
    .to_state = "elevated",
  };
  if (wyl_policy_store_foreach_session_event (store, session_event_expect_cb,
      &session_expect) != WYRELOG_E_OK)
    return 112;
  if (session_expect.matches != 2)
    return 113;
  gint64 perm_first = -1;
  gint64 perm_second = -1;
  if (wyl_policy_store_append_permission_state_event (store, "perm-dup-user",
      "wr.perm.dup", "perm-dup-scope", "grant", "dormant", "armed",
      &perm_first) != WYRELOG_E_OK)
    return 233;
  if (wyl_policy_store_append_permission_state_event (store, "perm-dup-user",
      "wr.perm.dup", "perm-dup-scope", "grant", "dormant", "armed",
      &perm_second) != WYRELOG_E_OK)
    return 234;
  if (perm_first <= 0 || perm_second <= perm_first)
    return 235;
  PermissionStateEventExpect perm_expect = {
    .subject_id = "perm-dup-user",
    .perm_id = "wr.perm.dup",
    .scope = "perm-dup-scope",
    .event = "grant",
    .from_state = "dormant",
    .to_state = "armed",
  };
  if (wyl_policy_store_foreach_permission_state_event (store,
      permission_state_event_expect_cb, &perm_expect) != WYRELOG_E_OK)
    return 236;
  if (perm_expect.matches != 2)
    return 237;
  return 0;
}

static gint
check_store_appends_audit_event (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 120;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 121;
  gboolean inserted = FALSE;
  if (wyl_policy_store_append_audit_event_full (store,
      "01890c10-2e3f-7000-8000-000000000001", 123,
      "audit-user", "read", "doc/1", "not_armed", "perm_state",
      "req-policy-store", WYL_DECISION_DENY, &inserted) != WYRELOG_E_OK)
    return 122;
  if (!inserted)
    return 123;

  sqlite3_stmt *stmt = NULL;
  static const gchar *sql =
      "SELECT subject_id, action, resource_id, deny_reason, deny_origin, "
      "request_id, decision FROM audit_events WHERE id = ?;";
  if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store), sql, -1, &stmt,
      NULL) != SQLITE_OK)
    return 124;
  if (sqlite3_bind_text (stmt, 1, "01890c10-2e3f-7000-8000-000000000001",
      -1, SQLITE_TRANSIENT) != SQLITE_OK) {
    sqlite3_finalize (stmt);
    return 125;
  }

  int step_rc = sqlite3_step (stmt);
  gint rc = 0;
  if (step_rc != SQLITE_ROW)
    rc = 126;
  else if (g_strcmp0 ((const gchar *) sqlite3_column_text (stmt, 0),
      "audit-user") != 0)
    rc = 127;
  else if (g_strcmp0 ((const gchar *) sqlite3_column_text (stmt, 1),
      "read") != 0)
    rc = 128;
  else if (g_strcmp0 ((const gchar *) sqlite3_column_text (stmt, 2),
      "doc/1") != 0)
    rc = 129;
  else if (g_strcmp0 ((const gchar *) sqlite3_column_text (stmt, 3),
      "not_armed") != 0)
    rc = 130;
  else if (g_strcmp0 ((const gchar *) sqlite3_column_text (stmt, 4),
      "perm_state") != 0)
    rc = 131;
  else if (g_strcmp0 ((const gchar *) sqlite3_column_text (stmt, 5),
      "req-policy-store") != 0)
    rc = 132;
  else if (sqlite3_column_int (stmt, 6) != WYL_DECISION_DENY)
    rc = 133;

  sqlite3_finalize (stmt);
  return rc;
}

static gint
check_store_iterates_audit_event (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 132;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 133;
  gboolean inserted = FALSE;
  if (wyl_policy_store_append_audit_event_full (store,
      "01890c10-2e3f-7000-8000-000000000002", 456,
      "audit-user", "write", "doc/2", "allowed", "test",
      "req-iter", WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_OK)
    return 134;

  AuditEventExpect expect = {
    .id = "01890c10-2e3f-7000-8000-000000000002",
    .created_at_us = 456,
    .subject_id = "audit-user",
    .action = "write",
    .resource_id = "doc/2",
    .deny_reason = "allowed",
    .deny_origin = "test",
    .request_id = "req-iter",
    .decision = WYL_DECISION_ALLOW,
  };
  if (wyl_policy_store_foreach_audit_event (store, audit_event_expect_cb,
      &expect) != WYRELOG_E_OK)
    return 135;
  if (expect.matches != 1)
    return 136;
  return 0;
}

static gint
check_store_append_audit_event_is_idempotent (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  static const gchar *id = "01890c10-2e3f-7000-8000-000000000005";

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 144;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 145;
  if (wyl_policy_store_append_audit_event (store, id, 777, NULL,
      "same.action", NULL, NULL, NULL, WYL_DECISION_ALLOW)
      != WYRELOG_E_OK)
    return 146;
  if (wyl_policy_store_append_audit_event (store, id, 777, NULL,
      "same.action", NULL, NULL, NULL, WYL_DECISION_ALLOW)
      != WYRELOG_E_OK)
    return 147;
  if (wyl_policy_store_append_audit_event (store, id, 777, NULL,
      "different.action", NULL, NULL, NULL, WYL_DECISION_ALLOW)
      != WYRELOG_E_POLICY)
    return 148;

  sqlite3_stmt *stmt = NULL;
  static const gchar *sql = "SELECT COUNT(*) FROM audit_events WHERE id = ?;";
  if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store), sql, -1, &stmt,
      NULL) != SQLITE_OK)
    return 149;
  if (sqlite3_bind_text (stmt, 1, id, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
    sqlite3_finalize (stmt);
    return 150;
  }

  int step_rc = sqlite3_step (stmt);
  gint rc = 0;
  if (step_rc != SQLITE_ROW)
    rc = 151;
  else if (sqlite3_column_int64 (stmt, 0) != 1)
    rc = 152;

  sqlite3_finalize (stmt);
  return rc;
}

static gint
check_store_records_audit_intention (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  static const gchar *id = "01890c10-2e3f-7000-8000-000000000006";

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 240;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 241;
  gboolean inserted = FALSE;
  if (wyl_policy_store_record_audit_intention_full (store, id, 1002,
      "audit-user", "read", "doc/intent", "not_armed", "perm_state",
      "req-intent", WYL_DECISION_DENY, &inserted) != WYRELOG_E_OK)
    return 242;
  if (!inserted)
    return 243;

  AuditIntentionExpect expect = {
    .id = id,
    .created_at_us = 1002,
    .subject_id = "audit-user",
    .action = "read",
    .resource_id = "doc/intent",
    .deny_reason = "not_armed",
    .deny_origin = "perm_state",
    .request_id = "req-intent",
    .decision = WYL_DECISION_DENY,
    .state = "pending",
    .attempt_count = 0,
  };
  if (wyl_policy_store_foreach_audit_intention (store, "pending",
      audit_intention_expect_cb, &expect) != WYRELOG_E_OK)
    return 244;
  if (expect.matches != 1)
    return 245;

  sqlite3_stmt *stmt = NULL;
  static const gchar *sql =
      "SELECT chain_prev, chain_hash, anchor_batch_id "
      "FROM audit_intentions WHERE audit_id = ?;";
  if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store), sql, -1, &stmt,
      NULL) != SQLITE_OK)
    return 246;
  if (sqlite3_bind_text (stmt, 1, id, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
    sqlite3_finalize (stmt);
    return 247;
  }

  int step_rc = sqlite3_step (stmt);
  gint rc = 0;
  if (step_rc != SQLITE_ROW)
    rc = 248;
  else if (sqlite3_column_type (stmt, 0) != SQLITE_NULL
      || sqlite3_column_type (stmt, 1) != SQLITE_NULL
      || sqlite3_column_type (stmt, 2) != SQLITE_NULL)
    rc = 249;

  sqlite3_finalize (stmt);
  return rc;
}

static gint
check_store_audit_intention_is_idempotent (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  static const gchar *id = "01890c10-2e3f-7000-8000-000000000007";

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 250;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 251;
  gboolean inserted = FALSE;
  if (wyl_policy_store_record_audit_intention_full (store, id, 1003,
      "audit-user", "same.action", NULL, NULL, NULL, "req-same",
      WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_OK)
    return 252;
  if (!inserted)
    return 253;
  inserted = TRUE;
  if (wyl_policy_store_record_audit_intention_full (store, id, 1003,
      "audit-user", "same.action", NULL, NULL, NULL, "req-same",
      WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_OK)
    return 254;
  if (inserted)
    return 255;
  if (wyl_policy_store_record_audit_intention_full (store, id, 1003,
      "audit-user", "different.action", NULL, NULL, NULL, "req-same",
      WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_POLICY)
    return 343;

  sqlite3_stmt *stmt = NULL;
  static const gchar *sql =
      "SELECT COUNT(*) FROM audit_intentions WHERE audit_id = ?;";
  if (sqlite3_prepare_v2 (wyl_policy_store_get_db (store), sql, -1, &stmt,
      NULL) != SQLITE_OK)
    return 257;
  if (sqlite3_bind_text (stmt, 1, id, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
    sqlite3_finalize (stmt);
    return 258;
  }

  int step_rc = sqlite3_step (stmt);
  gint rc = 0;
  if (step_rc != SQLITE_ROW)
    rc = 259;
  else if (sqlite3_column_int64 (stmt, 0) != 1)
    rc = 260;

  sqlite3_finalize (stmt);
  return rc;
}

static gint
check_store_marks_audit_intention_states (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  static const gchar *committed_id = "01890c10-2e3f-7000-8000-000000000008";
  static const gchar *failed_id = "01890c10-2e3f-7000-8000-000000000009";

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 261;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 262;
  gboolean inserted = FALSE;
  if (wyl_policy_store_record_audit_intention_full (store, committed_id, 1004,
      "audit-user", "commit.action", NULL, NULL, NULL, NULL,
      WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_OK)
    return 263;
  if (wyl_policy_store_record_audit_intention_full (store, failed_id, 1005,
      "audit-user", "fail.action", NULL, NULL, NULL, NULL,
      WYL_DECISION_DENY, &inserted) != WYRELOG_E_OK)
    return 264;
  if (wyl_policy_store_mark_audit_intention_committed (store, committed_id)
      != WYRELOG_E_OK)
    return 265;
  if (wyl_policy_store_mark_audit_intention_committed (store, committed_id)
      != WYRELOG_E_OK)
    return 283;
  if (wyl_policy_store_mark_audit_intention_failed (store, committed_id,
      "late failure") != WYRELOG_E_POLICY)
    return 284;
  if (wyl_policy_store_mark_audit_intention_failed (store, failed_id,
      "duckdb append failed") != WYRELOG_E_OK)
    return 266;
  if (wyl_policy_store_mark_audit_intention_committed (store, failed_id)
      != WYRELOG_E_OK)
    return 285;
  if (wyl_policy_store_mark_audit_intention_failed (store, failed_id,
      "late failure") != WYRELOG_E_POLICY)
    return 286;

  AuditIntentionExpect committed = {
    .id = committed_id,
    .created_at_us = 1004,
    .subject_id = "audit-user",
    .action = "commit.action",
    .decision = WYL_DECISION_ALLOW,
    .state = "committed",
    .attempt_count = 0,
  };
  if (wyl_policy_store_foreach_audit_intention (store, "committed",
      audit_intention_expect_cb, &committed) != WYRELOG_E_OK)
    return 267;
  if (committed.matches != 1)
    return 268;

  AuditIntentionExpect failed = {
    .id = failed_id,
    .created_at_us = 1005,
    .subject_id = "audit-user",
    .action = "fail.action",
    .decision = WYL_DECISION_DENY,
    .state = "committed",
    .attempt_count = 1,
  };
  if (wyl_policy_store_foreach_audit_intention (store, "committed",
      audit_intention_expect_cb, &failed) != WYRELOG_E_OK)
    return 269;
  if (failed.matches != 1)
    return 270;
  return 0;
}

static gint
check_store_rejects_bad_audit_intentions (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean inserted = FALSE;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 271;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 272;
  if (wyl_policy_store_record_audit_intention_full (NULL,
      "01890c10-2e3f-7000-8000-000000000010", 1, NULL, NULL, NULL, NULL,
      NULL, NULL, WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_INVALID)
    return 273;
  if (wyl_policy_store_record_audit_intention_full (store, NULL, 1, NULL,
      NULL, NULL, NULL, NULL, NULL, WYL_DECISION_ALLOW, &inserted)
      != WYRELOG_E_INVALID)
    return 274;
  if (wyl_policy_store_record_audit_intention_full (store,
      "01890c10-2e3f-7000-8000-000000000010", -1, NULL, NULL, NULL, NULL,
      NULL, NULL, WYL_DECISION_ALLOW, &inserted) != WYRELOG_E_INVALID)
    return 275;
  if (wyl_policy_store_record_audit_intention_full (store, "not-a-uuid", 1,
      NULL, NULL, NULL, NULL, NULL, NULL, WYL_DECISION_ALLOW, &inserted)
      != WYRELOG_E_INVALID)
    return 276;
  if (wyl_policy_store_record_audit_intention_full (store,
      "01890c10-2e3f-7000-8000-000000000010", 1, NULL, NULL, NULL, NULL,
      NULL, NULL, (wyl_decision_t) 9, &inserted) != WYRELOG_E_INVALID)
    return 277;
  if (wyl_policy_store_record_audit_intention_full (store,
      "01890c10-2e3f-7000-8000-000000000010", 1, NULL, NULL, NULL, NULL,
      NULL, NULL, WYL_DECISION_ALLOW, NULL) != WYRELOG_E_INVALID)
    return 278;
  if (wyl_policy_store_foreach_audit_intention (store, "unknown",
      audit_intention_expect_cb, NULL) != WYRELOG_E_INVALID)
    return 279;
  if (wyl_policy_store_foreach_audit_intention (store, NULL, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 280;
  if (wyl_policy_store_mark_audit_intention_committed (store,
      "01890c10-2e3f-7000-8000-000000000010") != WYRELOG_E_POLICY)
    return 281;
  if (wyl_policy_store_mark_audit_intention_failed (store,
      "01890c10-2e3f-7000-8000-000000000010", NULL)
      != WYRELOG_E_INVALID)
    return 282;
  return 0;
}

static gint
check_store_rejects_corrupt_audit_events (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 137;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 138;

  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "INSERT INTO audit_events "
      "(id, created_at_us, action, decision) "
      "VALUES ('not-a-uuid', 1, 'bad.id', 1);",
      NULL, NULL, NULL) != SQLITE_OK)
    return 139;
  if (wyl_policy_store_foreach_audit_event (store, audit_event_expect_cb,
      NULL) != WYRELOG_E_POLICY)
    return 140;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "DELETE FROM audit_events;", NULL, NULL, NULL) != SQLITE_OK)
    return 141;

  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "INSERT INTO audit_events "
      "(id, created_at_us, action, decision) "
      "VALUES ('01890c10-2e3f-7000-8000-000000000004', -1, "
      "'bad.timestamp', 1);", NULL, NULL, NULL) != SQLITE_OK)
    return 142;
  if (wyl_policy_store_foreach_audit_event (store, audit_event_expect_cb,
      NULL) != WYRELOG_E_POLICY)
    return 143;

  return 0;
}

static gint
check_store_rejects_bad_direct_permission (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean exists = FALSE;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 70;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 71;
  register_test_human (store, "direct-user");
  if (wyl_policy_store_grant_direct_permission (store, "direct-user",
      "missing-perm", "direct-scope") != WYRELOG_E_IO)
    return 72;
  if (wyl_policy_store_grant_direct_permission (NULL, "direct-user",
      "missing-perm", "direct-scope") != WYRELOG_E_INVALID)
    return 73;
  if (wyl_policy_store_revoke_direct_permission (store, NULL,
      "missing-perm", "direct-scope") != WYRELOG_E_INVALID)
    return 74;
  if (wyl_policy_store_direct_permission_exists (store, "direct-user",
      "missing-perm", "direct-scope", NULL) != WYRELOG_E_INVALID)
    return 75;
  if (wyl_policy_store_foreach_direct_permission (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 78;
  if (wyl_policy_store_append_direct_permission_event (store, NULL,
      "missing-perm", "direct-scope", "grant") != WYRELOG_E_INVALID)
    return 79;
  if (wyl_policy_store_foreach_direct_permission_event (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 80;
  if (wyl_policy_store_direct_permission_exists (store, "direct-user",
      "missing-perm", "direct-scope", &exists) != WYRELOG_E_OK)
    return 76;
  if (exists)
    return 77;
  return 0;
}

static gint
check_store_rejects_bad_role_permission (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 50;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 51;
  register_test_human (store, "role-user");
  register_test_human (store, "user");
  if (wyl_policy_store_grant_role_permission (store, "missing-role",
      "missing-perm") != WYRELOG_E_IO)
    return 52;
  if (wyl_policy_store_upsert_role (NULL, "role", "role") != WYRELOG_E_INVALID)
    return 53;
  if (wyl_policy_store_upsert_permission (store, "perm", "perm", "unknown")
      != WYRELOG_E_IO)
    return 54;
  if (wyl_policy_store_foreach_role_permission (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 55;
  if (wyl_policy_store_grant_role_inheritance (store, "missing-child",
      "missing-parent") != WYRELOG_E_IO)
    return 58;
  if (wyl_policy_store_foreach_role_inheritance (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 59;
  if (wyl_policy_store_grant_role_membership (store, "role-user",
      "missing-role", "role-scope") != WYRELOG_E_IO)
    return 97;
  if (wyl_policy_store_grant_role_membership (store, NULL, "missing-role",
      "role-scope") != WYRELOG_E_INVALID)
    return 98;
  if (wyl_policy_store_revoke_role_membership (store, NULL, "missing-role",
      "role-scope") != WYRELOG_E_INVALID)
    return 100;
  gboolean exists = TRUE;
  if (wyl_policy_store_role_membership_exists (store, NULL, "missing-role",
      "role-scope", &exists) != WYRELOG_E_INVALID)
    return 101;
  if (wyl_policy_store_foreach_role_membership (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 99;
  if (wyl_policy_store_append_role_membership_event (store, "role-user",
      "missing-role", "role-scope", "grant") != WYRELOG_E_IO)
    return 102;
  if (wyl_policy_store_append_role_membership_event (store, "role-user",
      "missing-role", "role-scope", "invalid") != WYRELOG_E_IO)
    return 103;
  if (wyl_policy_store_foreach_role_membership_event (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 104;
  if (wyl_policy_store_set_permission_state (store, NULL, "wr.read", "scope",
      "armed") != WYRELOG_E_INVALID)
    return 105;
  if (wyl_policy_store_set_permission_state (store, "user", NULL, "scope",
      "armed") != WYRELOG_E_INVALID)
    return 106;
  if (wyl_policy_store_set_permission_state (store, "user", "wr.read", NULL,
      "armed") != WYRELOG_E_INVALID)
    return 107;
  if (wyl_policy_store_set_permission_state (store, "user", "wr.read", "scope",
      NULL) != WYRELOG_E_INVALID)
    return 108;
  gboolean permission_state_exists = FALSE;
  if (wyl_policy_store_permission_state_exists (store, NULL, "wr.read", "scope",
      &permission_state_exists) != WYRELOG_E_INVALID)
    return 109;
  if (wyl_policy_store_permission_state_exists (store, "user", NULL, "scope",
      &permission_state_exists) != WYRELOG_E_INVALID)
    return 110;
  if (wyl_policy_store_permission_state_exists (store, "user", "wr.read", NULL,
      &permission_state_exists) != WYRELOG_E_INVALID)
    return 111;
  if (wyl_policy_store_permission_state_exists (store, "user", "wr.read",
      "scope", NULL) != WYRELOG_E_INVALID)
    return 112;
  if (wyl_policy_store_foreach_permission_state (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 113;
  if (wyl_policy_store_append_permission_state_event (store, NULL, "wr.read",
      "scope", "grant", "dormant", "armed", NULL) != WYRELOG_E_INVALID)
    return 114;
  if (wyl_policy_store_append_permission_state_event (store, "user", NULL,
      "scope", "grant", "dormant", "armed", NULL) != WYRELOG_E_INVALID)
    return 115;
  if (wyl_policy_store_append_permission_state_event (store, "user", "wr.read",
      NULL, "grant", "dormant", "armed", NULL) != WYRELOG_E_INVALID)
    return 116;
  if (wyl_policy_store_append_permission_state_event (store, "user", "wr.read",
      "scope", NULL, "dormant", "armed", NULL) != WYRELOG_E_INVALID)
    return 117;
  if (wyl_policy_store_append_permission_state_event (store, "user", "wr.read",
      "scope", "grant", NULL, "armed", NULL) != WYRELOG_E_INVALID)
    return 118;
  if (wyl_policy_store_append_permission_state_event (store, "user", "wr.read",
      "scope", "grant", "dormant", NULL, NULL) != WYRELOG_E_INVALID)
    return 119;
  if (wyl_policy_store_foreach_permission_state_event (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 120;
  if (wyl_policy_store_set_principal_state (store, NULL, "authenticated")
      != WYRELOG_E_INVALID)
    return 56;
  if (wyl_policy_store_foreach_principal_state (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 57;
  if (wyl_policy_store_append_principal_event (store, NULL, "login_ok",
      "unverified", "mfa_required", NULL) != WYRELOG_E_INVALID)
    return 92;
  if (wyl_policy_store_foreach_principal_event (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 93;
  if (wyl_policy_store_set_session_state (store, NULL, "active")
      != WYRELOG_E_INVALID)
    return 58;
  if (wyl_policy_store_foreach_session_state (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 59;
  if (wyl_policy_store_append_session_event (store, NULL, "request", "idle",
      "active", NULL) != WYRELOG_E_INVALID)
    return 60;
  if (wyl_policy_store_foreach_session_event (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 61;
  if (wyl_policy_store_append_audit_event (store, NULL, 0, NULL, NULL, NULL,
      NULL, NULL, WYL_DECISION_ALLOW) != WYRELOG_E_INVALID)
    return 94;
  if (wyl_policy_store_append_audit_event (store,
      "01890c10-2e3f-7000-8000-000000000003", -1, NULL, NULL, NULL,
      NULL, NULL, WYL_DECISION_ALLOW) != WYRELOG_E_INVALID)
    return 95;
  if (wyl_policy_store_append_audit_event (store, "audit-bad", 0, NULL,
      NULL, NULL, NULL, NULL, (wyl_decision_t) 9) != WYRELOG_E_INVALID)
    return 96;
  if (wyl_policy_store_foreach_audit_event (store, NULL, NULL)
      != WYRELOG_E_INVALID)
    return 105;
  return 0;
}

static gint
check_bootstrap_admin_applies_on_fresh_store (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 800;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 801;

  gboolean eligible = FALSE;
  if (wyl_policy_store_bootstrap_admin_eligible (store, &eligible)
      != WYRELOG_E_OK)
    return 802;
  if (!eligible)
    return 803;

  gboolean applied = FALSE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
      &applied, &existing) != WYRELOG_E_OK)
    return 804;
  if (!applied)
    return 805;
  if (existing != NULL)
    return 806;

  if (wyl_policy_store_bootstrap_admin_eligible (store, &eligible)
      != WYRELOG_E_OK)
    return 807;
  if (eligible)
    return 808;

  g_autofree gchar *subject = NULL;
  gint64 sealed_at_us = 0;
  if (wyl_policy_store_get_bootstrap_admin (store, &subject, &sealed_at_us)
      != WYRELOG_E_OK)
    return 809;
  if (g_strcmp0 (subject, "alice.root") != 0)
    return 810;
  if (sealed_at_us <= 0)
    return 811;

  gint membership_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM role_memberships "
      "WHERE subject_id = 'alice.root' "
      "  AND role_id = 'wr.system_admin' "
      "  AND scope = '__wr_default';", &membership_count) != 0)
    return 812;
  if (membership_count != 1)
    return 813;

  gint default_scope_state_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM session_states "
      "WHERE session_id = '__wr_default' "
      "  AND state = 'active';", &default_scope_state_count) != 0)
    return 816;
  if (default_scope_state_count != 1)
    return 817;

  gint default_scope_event_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM session_events "
      "WHERE session_id = '__wr_default' "
      "  AND event = 'request' "
      "  AND from_state = 'idle' "
      "  AND to_state = 'active';", &default_scope_event_count) != 0)
    return 818;
  if (default_scope_event_count != 1)
    return 819;

  gint skip_mfa_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM direct_permissions "
      "WHERE subject_id = 'alice.root' "
      "  AND perm_id = 'wr.login.skip_mfa';", &skip_mfa_count) != 0)
    return 814;
  if (skip_mfa_count != 0)
    return 815;

  return 0;
}

static gint
check_bootstrap_admin_same_subject_is_idempotent (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 820;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 821;

  gboolean applied = FALSE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
      &applied, &existing) != WYRELOG_E_OK)
    return 822;
  if (!applied)
    return 823;

  applied = TRUE;
  g_autofree gchar *existing2 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
      &applied, &existing2) != WYRELOG_E_OK)
    return 824;
  if (applied)
    return 825;
  if (existing2 != NULL)
    return 826;

  gint membership_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM role_memberships "
      "WHERE role_id = 'wr.system_admin';", &membership_count) != 0)
    return 827;
  if (membership_count != 1)
    return 828;

  gint marker_rows = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM wyrelog_config "
      "WHERE config_key = 'bootstrap_admin_subject';", &marker_rows) != 0)
    return 829;
  if (marker_rows != 1)
    return 830;

  return 0;
}

static gint
check_bootstrap_admin_different_subject_is_refused (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 840;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 841;

  gboolean applied = FALSE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
      &applied, &existing) != WYRELOG_E_OK)
    return 842;
  if (!applied)
    return 843;

  applied = TRUE;
  g_autofree gchar *existing2 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "bob.root", FALSE,
      &applied, &existing2) != WYRELOG_E_POLICY)
    return 844;
  if (applied)
    return 845;
  if (g_strcmp0 (existing2, "alice.root") != 0)
    return 846;

  gint membership_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM role_memberships "
      "WHERE subject_id = 'bob.root';", &membership_count) != 0)
    return 847;
  if (membership_count != 0)
    return 848;

  return 0;
}

static gint
check_bootstrap_admin_rejects_empty_subject (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 860;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 861;

  gboolean applied = TRUE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "", FALSE,
      &applied, &existing) != WYRELOG_E_INVALID)
    return 862;
  if (applied)
    return 863;
  if (existing != NULL)
    return 864;

  applied = TRUE;
  g_autofree gchar *existing2 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, NULL, FALSE,
      &applied, &existing2) != WYRELOG_E_INVALID)
    return 865;
  if (applied)
    return 866;
  if (existing2 != NULL)
    return 867;

  return 0;
}

static gint
check_bootstrap_admin_rejects_whitespace_subject (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 870;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 871;

  gboolean applied = TRUE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice root", FALSE,
      &applied, &existing) != WYRELOG_E_INVALID)
    return 872;
  if (applied)
    return 873;

  applied = TRUE;
  g_autofree gchar *existing2 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice/root", FALSE,
      &applied, &existing2) != WYRELOG_E_INVALID)
    return 874;
  if (applied)
    return 875;

  applied = TRUE;
  g_autofree gchar *existing3 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice\troot", FALSE,
      &applied, &existing3) != WYRELOG_E_INVALID)
    return 876;
  if (applied)
    return 877;

  return 0;
}

static gint
check_bootstrap_admin_rejects_overlong_subject (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 880;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 881;

  /* 129 'a's: one over the 128-byte limit. */
  gchar overlong[130];
  for (gsize i = 0; i < 129; i++)
    overlong[i] = 'a';
  overlong[129] = '\0';

  gboolean applied = TRUE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, overlong, FALSE,
      &applied, &existing) != WYRELOG_E_INVALID)
    return 882;
  if (applied)
    return 883;

  /* 2-char subject: under the 3-byte minimum. */
  applied = TRUE;
  g_autofree gchar *existing2 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "ab", FALSE,
      &applied, &existing2) != WYRELOG_E_INVALID)
    return 884;
  if (applied)
    return 885;

  return 0;
}

static gint
check_bootstrap_admin_seal_survives_reopen (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *tmpdir = g_dir_make_tmp ("wyl-policy-bootstrap-XXXXXX",
          &error);
  if (tmpdir == NULL)
    return 900;
  g_autofree gchar *store_path =
      g_build_filename (tmpdir, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (tmpdir, "policy.key", NULL);
  if (!write_policy_key (key_path, 7))
    return 901;

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 902;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 903;
    gboolean applied = FALSE;
    g_autofree gchar *existing = NULL;
    if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
        &applied, &existing) != WYRELOG_E_OK)
      return 904;
    if (!applied)
      return 905;
  }

  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 906;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 907;
    g_autofree gchar *subject = NULL;
    gint64 sealed_at_us = 0;
    if (wyl_policy_store_get_bootstrap_admin (store, &subject, &sealed_at_us)
        != WYRELOG_E_OK)
      return 908;
    if (g_strcmp0 (subject, "alice.root") != 0)
      return 909;
    if (sealed_at_us <= 0)
      return 910;
    gboolean eligible = TRUE;
    if (wyl_policy_store_bootstrap_admin_eligible (store, &eligible)
        != WYRELOG_E_OK)
      return 911;
    if (eligible)
      return 912;
  }

  (void) g_remove (store_path);
  (void) g_remove (key_path);
  (void) g_rmdir (tmpdir);
  return 0;
}

static gint
check_bootstrap_admin_legacy_skip_migration (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *tmpdir = g_dir_make_tmp ("wyl-policy-legacy-XXXXXX",
          &error);
  if (tmpdir == NULL)
    return 920;
  g_autofree gchar *store_path =
      g_build_filename (tmpdir, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (tmpdir, "policy.key", NULL);
  if (!write_policy_key (key_path, 11))
    return 921;

  /* Stage a pre-#305 store: schema present, an admin membership row,
   * no bootstrap_admin_subject marker. */
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 922;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 923;
    register_test_human (store, "legacy.admin");
    if (wyl_policy_store_grant_role_membership (store, "legacy.admin",
        "wr.system_admin", "__wr_default") != WYRELOG_E_OK)
      return 924;
    /* Erase any marker the migration may have written so this
     * fixture genuinely looks like a pre-#305 store on the next
     * open. */
    if (sqlite3_exec (wyl_policy_store_get_db (store),
        "DELETE FROM wyrelog_config "
        "WHERE config_key IN ('bootstrap_admin_subject',"
        "                     'bootstrap_admin_sealed_at_us');",
        NULL, NULL, NULL) != SQLITE_OK)
      return 925;
  }

  /* Reopen and re-run create_schema: migration should plant the
   * legacy-skip sentinel. */
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    if (open_encrypted_policy_store (store_path, key_path, &store)
        != WYRELOG_E_OK)
      return 926;
    if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 927;

    g_autofree gchar *subject = NULL;
    gint64 sealed_at_us = 0;
    if (wyl_policy_store_get_bootstrap_admin (store, &subject, &sealed_at_us)
        != WYRELOG_E_OK)
      return 928;
    if (g_strcmp0 (subject, "legacy-skip") != 0)
      return 929;

    gboolean eligible = TRUE;
    if (wyl_policy_store_bootstrap_admin_eligible (store, &eligible)
        != WYRELOG_E_OK)
      return 930;
    if (eligible)
      return 931;

    /* A bootstrap attempt against a legacy-skip store must refuse
     * and report the sentinel as the existing subject. */
    gboolean applied = TRUE;
    g_autofree gchar *existing = NULL;
    if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
        &applied, &existing) != WYRELOG_E_POLICY)
      return 932;
    if (applied)
      return 933;
    if (g_strcmp0 (existing, "legacy-skip") != 0)
      return 934;
  }

  (void) g_remove (store_path);
  (void) g_remove (key_path);
  (void) g_rmdir (tmpdir);
  return 0;
}

static gint
check_bootstrap_admin_allow_skip_mfa_flag (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;

  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 940;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 941;

  gboolean applied = FALSE;
  g_autofree gchar *existing = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", TRUE,
      &applied, &existing) != WYRELOG_E_OK)
    return 942;
  if (!applied)
    return 943;

  gint skip_mfa_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM direct_permissions "
      "WHERE subject_id = 'alice.root' "
      "  AND perm_id = 'wr.login.skip_mfa' "
      "  AND scope = 'login';", &skip_mfa_count) != 0)
    return 944;
  if (skip_mfa_count != 1)
    return 945;

  gint skip_mfa_state_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM permission_states "
      "WHERE subject_id = 'alice.root' "
      "  AND perm_id = 'wr.login.skip_mfa' "
      "  AND scope = 'login' "
      "  AND state = 'armed';", &skip_mfa_state_count) != 0)
    return 946;
  if (skip_mfa_state_count != 1)
    return 947;

  gint skip_mfa_state_event_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM permission_state_events "
      "WHERE subject_id = 'alice.root' "
      "  AND perm_id = 'wr.login.skip_mfa' "
      "  AND scope = 'login' "
      "  AND event = 'grant' "
      "  AND from_state = 'dormant' "
      "  AND to_state = 'armed';", &skip_mfa_state_event_count) != 0)
    return 948;
  if (skip_mfa_state_event_count != 1)
    return 949;

  /* Reapply with allow_login_skip_mfa = FALSE: idempotent no-op, the
   * existing skip-mfa grant and state remain untouched. */
  applied = TRUE;
  g_autofree gchar *existing2 = NULL;
  if (wyl_policy_store_apply_bootstrap_admin (store, "alice.root", FALSE,
      &applied, &existing2) != WYRELOG_E_OK)
    return 950;
  if (applied)
    return 951;

  if (count_rows (store,
      "SELECT COUNT(*) FROM direct_permissions "
      "WHERE subject_id = 'alice.root' "
      "  AND perm_id = 'wr.login.skip_mfa';", &skip_mfa_count) != 0)
    return 952;
  if (skip_mfa_count != 1)
    return 953;

  if (count_rows (store,
      "SELECT COUNT(*) FROM permission_states "
      "WHERE subject_id = 'alice.root' "
      "  AND perm_id = 'wr.login.skip_mfa';", &skip_mfa_state_count) != 0)
    return 954;
  if (skip_mfa_state_count != 1)
    return 955;

  return 0;
}

static gint
check_store_provisions_fact_graph (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-prov-XXXXXX", &error);
  if (root == NULL)
    return 960;
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK)
    return 961;
  if (wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 962;
  register_test_human (store, "tenant-owner");
  if (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner", &created)
      != WYRELOG_E_OK || !created)
    return 963;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
    {"object", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.edge", columns, G_N_ELEMENTS (columns)},
  };

  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-prov", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &opts, NULL,
      op_uuid) != WYRELOG_E_OK)
    return 964;
  if (op_uuid[0] == '\0')
    return 965;

  gint provisioning_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov' AND lifecycle_state='provisioning' "
      "AND store_uuid IS NOT NULL;", &provisioning_count) != 0)
    return 966;
  if (provisioning_count != 1)
    return 967;

  gint reserved_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graph_provisioning WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov' AND phase='reserved';", &reserved_count) != 0)
    return 968;
  if (reserved_count != 1)
    return 969;

  gint absent_evidence_count = 0;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graph_provisioning WHERE "
      "windows_operation_evidence_version IS NULL "
      "AND windows_graph_volume_serial IS NULL "
      "AND windows_graph_file_id IS NULL "
      "AND windows_artifact_volume_serial IS NULL "
      "AND windows_artifact_file_id IS NULL "
      "AND darwin_operation_evidence IS NULL;", &absent_evidence_count) != 0)
    return 9691;
  if (absent_evidence_count != 1)
    return 9692;

#ifdef G_OS_WIN32
  WylPolicyGraphProvisioningRecord *provisioning = NULL;
  WylFactGraphWinOperationEvidence evidence = { 0 };
  wyl_id_t operation_id;
  if (wyl_id_parse (op_uuid, &operation_id) != WYRELOG_E_OK)
    return 9693;
  evidence.version = WYL_FACT_GRAPH_WIN_OPERATION_EVIDENCE_VERSION;
  memcpy (evidence.operation_uuid, operation_id.bytes,
      sizeof evidence.operation_uuid);
  evidence.graph_identity.volume_serial = G_GUINT64_CONSTANT (0x8000000000000001);
  evidence.graph_identity.file_id[0] = 1;
  evidence.artifact_identity.volume_serial = G_GUINT64_CONSTANT (0xffffffffffffffff);
  evidence.artifact_identity.file_id[0] = 2;
  if (wyl_policy_store_graph_provisioning_set_windows_evidence (store, op_uuid,
      &evidence) != WYRELOG_E_OK)
    return 9694;
  if (wyl_policy_store_graph_provisioning_read (store, op_uuid, &provisioning)
      != WYRELOG_E_OK || provisioning == NULL
      || !provisioning->has_windows_evidence
      || memcmp (&provisioning->windows_evidence, &evidence,
      sizeof evidence) != 0)
    return 9695;
  wyl_policy_graph_provisioning_record_free (provisioning);
  evidence.graph_identity.file_id[1] = 1;
  if (wyl_policy_store_graph_provisioning_set_windows_evidence (store, op_uuid,
      &evidence) != WYRELOG_E_POLICY)
    return 9696;
#endif

  /* Idempotent resume: the same operation UUID, no second reservation. */
  gchar op_uuid_again[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &opts, NULL,
      op_uuid_again) != WYRELOG_E_OK)
    return 970;
  if (g_strcmp0 (op_uuid, op_uuid_again) != 0)
    return 971;
  if (count_rows (store,
      "SELECT COUNT(*) FROM fact_graph_provisioning WHERE tenant_id='tenant-a' "
      "AND graph_id='graph-prov';", &reserved_count) != 0)
    return 972;
  if (reserved_count != 1)
    return 973;

  /* A legacy graph occupying the name is a create conflict, not a resume. */
  wyl_policy_fact_graph_create_options_t legacy =
      make_fact_graph_options ("tenant-a", "graph-legacy", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &legacy, NULL) != WYRELOG_E_OK)
    return 974;
  gchar op_uuid_conflict[WYL_ID_STRING_BUF] = { 0 };
  if (wyl_policy_store_create_fact_graph_provisioning (store, &legacy, NULL,
      op_uuid_conflict) != WYRELOG_E_POLICY)
    return 975;

  return 0;
}

static gint
check_store_fact_graph_materialization_state (void)
{
  static const gchar *const names[] = {
    "unknown", "never", "pending", "materialized",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (names); i++) {
    WylPolicyGraphMaterializationState state;
    if (!wyl_policy_graph_materialization_state_parse (names[i], &state)
        || g_strcmp0 (wyl_policy_graph_materialization_state_name (state),
        names[i]) != 0)
      return 976;
  }
  WylPolicyGraphMaterializationState invalid_state;
  if (wyl_policy_graph_materialization_state_parse ("invalid",
      &invalid_state) || wyl_policy_graph_materialization_state_name (
        (WylPolicyGraphMaterializationState) 99) != NULL)
    return 977;

  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-facts-materialization-XXXXXX", &error);
  if (root == NULL)
    return 978;
  g_autoptr (wyl_policy_store_t) store = NULL;
  gboolean created = FALSE;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK
      ) return 979;
  register_test_human (store,"tenant-owner");
  if (wyl_policy_store_create_tenant (store,"tenant-a","tenant-owner",&created)
      != WYRELOG_E_OK || !created) return 979;

  const wyl_policy_fact_graph_column_t columns[] = {
    {"subject", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t relations[] = {
    {"site.node", columns, G_N_ELEMENTS (columns)},
  };
  wyl_policy_fact_graph_create_options_t opts =
      make_fact_graph_options ("tenant-a", "graph-main", root, relations,
          G_N_ELEMENTS (relations), NULL, 0);
  if (wyl_policy_store_create_fact_graph (store, &opts, NULL)
      != WYRELOG_E_OK)
    return 980;

  WylPolicyGraphMaterializationState state;
  if (wyl_policy_store_read_fact_graph_materialization (store, "tenant-a",
      "graph-main", &state) != WYRELOG_E_OK
      || state != WYL_POLICY_GRAPH_MATERIALIZATION_NEVER)
    return 981;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  if (wyl_policy_store_read_graph_authority (store, "tenant-a", "graph-main",
      &authority) != WYRELOG_E_OK || authority == NULL
      || authority->materialization_state
      != WYL_POLICY_GRAPH_MATERIALIZATION_NEVER) {
    wyl_policy_graph_authority_record_free (authority);
    return 982;
  }
  wyl_policy_graph_authority_record_free (authority);

  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  if (wyl_policy_store_transition_fact_graph_materialization (store,
      "tenant-a", "graph-main", WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
      WYL_POLICY_GRAPH_MATERIALIZATION_PENDING, &result) != WYRELOG_E_OK
      || result != WYL_POLICY_AUTHORITY_MUTATION_APPLIED)
    return 983;
  if (wyl_policy_store_transition_fact_graph_materialization (store,
      "tenant-a", "graph-main", WYL_POLICY_GRAPH_MATERIALIZATION_UNKNOWN,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &result) != WYRELOG_E_OK
      || result != WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION)
    return 9831;
  if (wyl_policy_store_transition_fact_graph_materialization (store,
      "tenant-a", "graph-main", WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &result) != WYRELOG_E_OK
      || result != WYL_POLICY_AUTHORITY_MUTATION_STALE)
    return 984;
  if (wyl_policy_store_transition_fact_graph_materialization (store,
      "tenant-a", "graph-main", WYL_POLICY_GRAPH_MATERIALIZATION_PENDING,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &result) != WYRELOG_E_OK
      || result != WYL_POLICY_AUTHORITY_MUTATION_APPLIED)
    return 985;
  if (wyl_policy_store_transition_fact_graph_materialization (store,
      "tenant-a", "graph-main",
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &result) != WYRELOG_E_OK
      || result != WYL_POLICY_AUTHORITY_MUTATION_UNCHANGED_REPLAY)
    return 986;
  if (wyl_policy_store_transition_fact_graph_materialization (store,
      "tenant-a", "graph-main",
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED,
      WYL_POLICY_GRAPH_MATERIALIZATION_PENDING, &result) != WYRELOG_E_OK
      || result != WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION)
    return 987;
  if (wyl_policy_store_read_fact_graph_materialization (store, "tenant-a",
      "graph-main", &state) != WYRELOG_E_OK
      || state != WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED)
    return 988;

  g_clear_pointer (&store, wyl_policy_store_close);
  return cleanup_fact_graph_root (root) ? 0 : 989;
}

static gint
check_audit_scope_rejects_cross_scope_privilege (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9401;

  register_test_human (store, "cross-scope-auditor");
  if (wyl_policy_store_apply_role_membership_mutation (store,
      "cross-scope-auditor", "wr.system_admin", "tenant-a", TRUE)
      != WYRELOG_E_OK)
    return 9402;
  wyrelog_error_t cross_scope_rc =
      wyl_policy_store_apply_role_membership_mutation (store,
          "cross-scope-auditor", "wr.auditor", "__wr_default", TRUE);
  if (cross_scope_rc != WYRELOG_E_POLICY)
    return 9403;

  gboolean exists = FALSE;
  if (wyl_policy_store_role_membership_exists (store, "cross-scope-auditor",
      "wr.auditor", "__wr_default", &exists) != WYRELOG_E_OK || exists)
    return 9404;

  register_test_human (store, "separate-admin");
  register_test_human (store, "separate-auditor");
  /* A separate dedicated auditor may coexist with a distinct operator. */
  if (wyl_policy_store_apply_role_membership_mutation (store,
      "separate-admin", "wr.system_admin", "__wr_default", TRUE)
      != WYRELOG_E_OK
      || wyl_policy_store_apply_role_membership_mutation (store,
      "separate-auditor", "wr.auditor", "__wr_default", TRUE)
      != WYRELOG_E_OK
      || wyl_policy_store_apply_direct_permission_mutation (store,
      "separate-auditor", "wr.stream.read", "tenant-z", TRUE)
      != WYRELOG_E_OK)
    return 9407;
  /* fact.read is control-plane authority despite its read-only name. */
  gboolean fact_read_exists = FALSE;
  if (wyl_policy_store_apply_direct_permission_mutation (store,
      "separate-auditor", "wr.fact.read", "tenant-z", TRUE)
      != WYRELOG_E_POLICY
      || wyl_policy_store_direct_permission_exists (store,
      "separate-auditor", "wr.fact.read", "tenant-z",
      &fact_read_exists) != WYRELOG_E_OK || fact_read_exists)
    return 9408;

  if (wyl_policy_store_upsert_role (store, "site.audit-reader",
      "custom audit reader") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_permission (store, "site.audit-reader",
      "wr.audit.read") != WYRELOG_E_OK)
    return 9405;
  /* A custom role with audit-read authority may not coexist with privileged
   * authority at a different scope. */
  register_test_human (store, "cross-scope-custom");
  if (wyl_policy_store_grant_role_membership (store, "cross-scope-custom",
      "site.audit-reader", "__wr_default") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_membership (store, "cross-scope-custom",
      "wr.system_admin", "tenant-b") != WYRELOG_E_OK
      || wyl_policy_store_validate_snapshot (store) != WYRELOG_E_POLICY)
    return 9406;
  return 0;
}

static gint
check_audit_so_d_permission_taxonomy (void)
{
  /* Keep this expected data-plane allowlist independent of the SQL builder.
   * Iterating the built-in catalog then detects a new control permission that
   * validation forgot, including permissions granted by custom roles. */
  static const gchar *const expected_data_permissions[] = {
    "wr.stream.read", "wr.stream.list", "wr.svc.read_decision"
  };
  static const gchar *const required_control_permissions[] = {
    "wr.sys.admin", "wr.svc.admin", "wr.policy.write",
    "wr.policy.grant_role", "wr.svc.grant_role", "wr.tenant.manage", "wr.tenant.create",
    "wr.sys.key_rotate", "wr.sys.reload_template",
    "wr.service_principal.manage", "wr.service_credential.manage",
    "wr.service.self_authorize", "wr.svc.unfreeze", "wr.audit.write",
    "wr.sys.merkle_seal"
  };
  static const gchar *const incompatible_roles[] = {
    WYL_AUDIT_INCOMPATIBLE_ROLE_IDS
  };
  static const gchar *const audit_permissions[] = {
    WYL_PROFILE_WIDE_AUDIT_PERMISSION_IDS
  };
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9411;

  register_test_human (store, "direct-audit-reader");
  for (gsize i = 0; i < G_N_ELEMENTS (audit_permissions); i++) {
    if (wyl_policy_store_apply_direct_permission_mutation (store,
        "direct-audit-reader", audit_permissions[i], "__wr_default", TRUE)
        != WYRELOG_E_OK)
      return 9412;
  }
  for (gsize i = 0; i < G_N_ELEMENTS (required_control_permissions); i++) {
    wyl_permission_plane_t plane = WYL_PERMISSION_PLANE_LAST_;
    gboolean exists = FALSE;
    if (wyl_policy_store_permission_exists (store,
        required_control_permissions[i], &exists) != WYRELOG_E_OK || !exists
        || wyl_policy_store_permission_plane (store,
        required_control_permissions[i], &plane) != WYRELOG_E_OK
        || plane != WYL_PERMISSION_PLANE_CONTROL)
      return 9419;
  }
  for (gsize i = 0; i < G_N_ELEMENTS (expected_data_permissions); i++) {
    wyl_permission_plane_t plane = WYL_PERMISSION_PLANE_LAST_;
    if (wyl_policy_store_permission_plane (store,
        expected_data_permissions[i], &plane) != WYRELOG_E_OK
        || plane != WYL_PERMISSION_PLANE_DATA)
      return 9420;
    if (wyl_policy_store_apply_direct_permission_mutation (store,
        "direct-audit-reader", expected_data_permissions[i], "tenant-a",
        TRUE) != WYRELOG_E_OK)
      return 9421;
  }
  for (gsize i = 0; i < wyl_policy_store_builtin_permission_count (); i++) {
    const gchar *permission = wyl_policy_store_builtin_permission_id (i);
    wyl_permission_plane_t plane = WYL_PERMISSION_PLANE_LAST_;
    gboolean expected_data = FALSE;
    for (gsize j = 0; j < G_N_ELEMENTS (expected_data_permissions); j++)
      expected_data |= g_str_equal (permission, expected_data_permissions[j]);
    if (wyl_policy_store_permission_plane (store, permission, &plane)
        != WYRELOG_E_OK
        || plane != (expected_data ? WYL_PERMISSION_PLANE_DATA
                      : WYL_PERMISSION_PLANE_CONTROL))
      return 9422;
    if (expected_data || g_str_equal (permission, "wr.audit.read")
        || g_str_equal (permission, "wr.audit.explain"))
      continue;
    gboolean exists = FALSE;
    if (wyl_policy_store_apply_direct_permission_mutation (store,
        "direct-audit-reader", permission, "tenant-a", TRUE)
        != WYRELOG_E_POLICY
        || wyl_policy_store_direct_permission_exists (store,
        "direct-audit-reader", permission, "tenant-a",
        &exists) != WYRELOG_E_OK || exists)
      return 9413;
  }
  for (gsize i = 0; i < G_N_ELEMENTS (incompatible_roles); i++) {
    gboolean exists = FALSE;
    gboolean role_exists = FALSE;
    wyrelog_error_t role_rc = wyl_policy_store_role_exists (store,
            incompatible_roles[i], &role_exists);
    if (role_rc == WYRELOG_E_OK && !role_exists)
      role_rc = wyl_policy_store_upsert_role (store, incompatible_roles[i],
              incompatible_roles[i]);
    wyrelog_error_t membership_rc = role_rc == WYRELOG_E_OK
        ? wyl_policy_store_apply_role_membership_mutation (store,
            "direct-audit-reader", incompatible_roles[i], "tenant-role",
            TRUE) : role_rc;
    wyrelog_error_t exists_rc = membership_rc == WYRELOG_E_POLICY
        ? wyl_policy_store_role_membership_exists (store,
            "direct-audit-reader", incompatible_roles[i], "tenant-role",
            &exists) : membership_rc;
    if (role_rc != WYRELOG_E_OK || membership_rc != WYRELOG_E_POLICY
        || exists_rc != WYRELOG_E_OK || exists)
      return 9418;
  }

  for (gsize i = 0; i < wyl_policy_store_builtin_permission_count (); i++) {
    const gchar *permission = wyl_policy_store_builtin_permission_id (i);
    gboolean expected_data = FALSE;
    for (gsize j = 0; j < G_N_ELEMENTS (expected_data_permissions); j++)
      expected_data |= g_str_equal (permission, expected_data_permissions[j]);
    if (expected_data || g_str_equal (permission, "wr.audit.read")
        || g_str_equal (permission, "wr.audit.explain"))
      continue;
    g_clear_pointer (&store, wyl_policy_store_close);
    if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
        || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
      return 9414;
    if (wyl_policy_store_upsert_role (store, "site.audit-reader",
        "custom profile-wide audit reader") != WYRELOG_E_OK)
      return 9415;
    for (gsize j = 0; j < G_N_ELEMENTS (audit_permissions); j++) {
      if (wyl_policy_store_grant_role_permission (store, "site.audit-reader",
          audit_permissions[j]) != WYRELOG_E_OK)
        return 9416;
    }
    register_test_human (store, "inherited-auditor");
    if (wyl_policy_store_grant_role_membership (store, "inherited-auditor",
        "site.audit-reader", "__wr_default") != WYRELOG_E_OK
        || wyl_policy_store_upsert_role (store, "site.privilege-base",
        "custom incompatible authority") != WYRELOG_E_OK
        || wyl_policy_store_grant_role_permission (store,
        "site.privilege-base", permission)
        != WYRELOG_E_OK
        || wyl_policy_store_upsert_role (store, "site.inherited-privilege",
        "inherited incompatible authority") != WYRELOG_E_OK
        || wyl_policy_store_grant_role_inheritance (store,
        "site.inherited-privilege", "site.privilege-base")
        != WYRELOG_E_OK
        || wyl_policy_store_apply_role_membership_mutation (store,
        "inherited-auditor", "site.inherited-privilege", "tenant-b", TRUE)
        != WYRELOG_E_POLICY)
      return 9417;
    gboolean global_role_exists = FALSE;
    if (wyl_policy_store_role_membership_exists (store,
        "inherited-auditor", "site.inherited-privilege", "tenant-b",
        &global_role_exists) != WYRELOG_E_OK || global_role_exists)
      return 9424;
    /* The local guard must catch the same custom-role permission when the
     * auditor has only a tenant-scoped grant, outside the global guard. */
    register_test_human (store, "local-auditor");
    if (wyl_policy_store_grant_role_membership (store, "local-auditor",
        "site.audit-reader", "tenant-c") != WYRELOG_E_OK
        || wyl_policy_store_apply_role_membership_mutation (store,
        "local-auditor", "site.inherited-privilege", "tenant-c", TRUE)
        != WYRELOG_E_POLICY)
      return 9425;
    gboolean local_role_exists = FALSE;
    if (wyl_policy_store_role_membership_exists (store,
        "local-auditor", "site.inherited-privilege", "tenant-c",
        &local_role_exists) != WYRELOG_E_OK || local_role_exists)
      return 9426;
  }
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  register_test_human (store, "site-custom-auditor");
  register_test_human (store, "catalog-auditor");
  if (wyl_policy_store_upsert_permission (store, "site.control.approve",
      "custom control", "basic") != WYRELOG_E_OK
      || wyl_policy_store_upsert_role (store, "site.audit-reader",
      "custom audit reader") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_permission (store, "site.audit-reader",
      "wr.audit.read") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_membership (store, "site-custom-auditor",
      "site.audit-reader", "__wr_default") != WYRELOG_E_OK
      || wyl_policy_store_upsert_role (store, "site.control-role",
      "custom control role") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_permission (store,
      "site.control-role", "site.control.approve") != WYRELOG_E_OK
      || wyl_policy_store_apply_role_membership_mutation (store,
      "site-custom-auditor", "site.control-role", "tenant-a", TRUE)
      != WYRELOG_E_POLICY)
    return 9423;
  /* An allowlisted ID becomes CONTROL if its catalog metadata drifts.
   * Snapshot validation must classify it the same way as the plane API. */
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  register_test_human (store, "site-custom-auditor");
  register_test_human (store, "catalog-auditor");
  if (wyl_policy_store_upsert_role (store, "site.audit-reader",
      "custom audit reader") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_permission (store, "site.audit-reader",
      "wr.audit.read") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_membership (store, "catalog-auditor",
      "site.audit-reader", "tenant-a") != WYRELOG_E_OK
      || wyl_policy_store_grant_direct_permission (store,
      "catalog-auditor", "wr.stream.read", "tenant-a") != WYRELOG_E_OK)
    return 9427;
  if (sqlite3_exec (wyl_policy_store_get_db (store),
      "UPDATE permissions SET class = 'critical' "
      "WHERE perm_id = 'wr.stream.read';", NULL, NULL, NULL) != SQLITE_OK)
    return 9428;
  wyl_permission_plane_t drifted_plane = WYL_PERMISSION_PLANE_LAST_;
  if (wyl_policy_store_permission_plane (store, "wr.stream.read",
      &drifted_plane) != WYRELOG_E_OK
      || drifted_plane != WYL_PERMISSION_PLANE_CONTROL
      || wyl_policy_store_validate_snapshot (store) != WYRELOG_E_POLICY)
    return 9429;
  return 0;
}

/*
 * #1259: MFA enrollment accepts any human principal the store knows -- a
 * role membership or a direct permission -- and never a service principal,
 * whatever it holds.  #1316: a principal state alone is not enough.
 */
static gint
check_store_subject_has_human_identity (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  if (wyl_policy_store_open (NULL, &store) != WYRELOG_E_OK
      || wyl_policy_store_create_schema (store) != WYRELOG_E_OK)
    return 9501;
  register_test_human (store, "id-role");
  register_test_human (store, "id-direct");
  if (wyl_policy_store_set_principal_state (store, "id-state",
      "authenticated") != WYRELOG_E_OK
      || wyl_policy_store_grant_role_membership (store, "id-role",
      "wr.viewer", "tenant-y") != WYRELOG_E_OK
      || wyl_policy_store_grant_direct_permission (store, "id-direct",
      "wr.graph.manage", "tenant-y") != WYRELOG_E_OK)
    return 9502;

  static const struct
  {
    const gchar *subject;
    gboolean expected;
  } cases[] = {
    /* #1316: a principal state alone is not an identity.  An anonymous
     * /auth/login writes one for any name, so it proves nothing. */
    {"id-state", FALSE},
    {"id-role", TRUE},
    {"id-direct", TRUE},
    {"id-none", FALSE},
    {"svc:id:worker", FALSE},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    gboolean found = !cases[i].expected;
    if (wyl_policy_store_subject_has_human_identity (store, cases[i].subject,
        &found) != WYRELOG_E_OK || found != cases[i].expected) {
      g_printerr ("human identity for %s: %d\n", cases[i].subject, found);
      return 9503;
    }
  }
  gboolean ignored = FALSE;
  if (wyl_policy_store_subject_has_human_identity (store, NULL, &ignored)
      != WYRELOG_E_INVALID
      || wyl_policy_store_subject_has_human_identity (store, "id-state", NULL)
      != WYRELOG_E_INVALID)
    return 9504;
  return 0;
}

typedef struct
{
  GMutex mutex;
  GCond condition;
  gboolean started;
  const gchar *path;
  const gchar *sql;
  int result;
  int changed;
} TenantDeleteRace;

static int
tenant_delete_race_busy (void *data, int attempts)
{
  TenantDeleteRace *race = data;
  g_mutex_lock (&race->mutex);
  race->started = TRUE;
  g_cond_signal (&race->condition);
  g_mutex_unlock (&race->mutex);
  g_usleep (1000);
  return attempts < 10000;
}

static gpointer
tenant_delete_race_writer (gpointer data)
{
  TenantDeleteRace *race = data;
  sqlite3 *db = NULL;
  g_assert_cmpint (sqlite3_open (race->path, &db), ==, SQLITE_OK);
  sqlite3_busy_handler (db, tenant_delete_race_busy, race);
  race->result = sqlite3_exec (db, race->sql, NULL, NULL, NULL);
  race->changed = sqlite3_changes (db);
  sqlite3_close (db);
  return NULL;
}

static void
check_tenant_delete_races (void)
{
  const gchar *writes[] = {
    "INSERT INTO permission_states(subject_id,perm_id,scope,state) VALUES('late','site.test','race','armed')",
    "UPDATE tenants SET lifecycle_state='unsealing',lifecycle_generation=lifecycle_generation+1 WHERE tenant_id='race' AND lifecycle_state='sealed'",
  };
  for (guint i = 0; i < G_N_ELEMENTS (writes); i++) {
    g_autofree gchar *dir = g_dir_make_tmp ("wyl-delete-race-XXXXXX", NULL);
    g_autofree gchar *path = g_build_filename (dir, "policy.sqlite", NULL);
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_assert_cmpint (wyl_policy_store_open (path, &store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
    register_test_human (store, "alice");
    register_test_human (store, "late");
    gboolean created = FALSE;
    g_assert_cmpint (wyl_policy_store_create_tenant (store, "race", "alice", &created), ==, WYRELOG_E_OK);
    WylPolicyAuthorityMutationResult result;
    g_assert_cmpint (wyl_policy_store_reconcile_tenant_authority (store, "race", WYL_POLICY_TENANT_LIFECYCLE_SEALED, 0, 0, &result), ==, WYRELOG_E_OK);
    g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
    gchar request[WYL_REQUEST_ID_STRING_BUF];
    g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
    g_auto (WylTenantDeleteRecord) record = {0};
    g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_tenant_delete_commit (store, "race", "alice", request, FALSE, "none", &record), ==, WYRELOG_E_OK);
    TenantDeleteRace race = {.path=path,.sql=writes[i]};
    g_mutex_init (&race.mutex); g_cond_init (&race.condition);
    GThread *writer = g_thread_new ("delete-race", tenant_delete_race_writer, &race);
    g_mutex_lock (&race.mutex);
    gint64 deadline = g_get_monotonic_time () + 10 * G_USEC_PER_SEC;
    while (!race.started)
      g_assert_true (g_cond_wait_until (&race.condition, &race.mutex, deadline));
    g_mutex_unlock (&race.mutex);
    g_assert_cmpint (wyl_policy_store_commit_mutation (store), ==, WYRELOG_E_OK);
    g_thread_join (writer);
    if (i == 0) g_assert_cmpint (race.result, ==, SQLITE_CONSTRAINT);
    else g_assert_cmpint (race.result, ==, SQLITE_OK);
    g_assert_cmpint (race.changed, ==, 0);
    g_cond_clear (&race.condition); g_mutex_clear (&race.mutex);
    g_clear_pointer (&store, wyl_policy_store_close);
    g_remove (path); g_rmdir (dir);
  }
}

static void
check_tenant_delete_schema (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (":memory:", &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  register_test_human (store, "alice");
  register_test_human (store, "human-holder");
  register_test_human (store, "state-holder");
  register_test_human (store, "late-holder");
  sqlite3 *db = wyl_policy_store_get_db (store);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT tenant_id,request_id,actor,phase,manifest FROM tenant_delete_journals",
      -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_DONE);
  sqlite3_finalize (stmt);
  gboolean created = FALSE;
  g_assert_cmpint (wyl_policy_store_create_tenant (store, "delete-test", "alice", &created), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_tenant (store, "unrelated", "alice", &created), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "INSERT INTO service_principals(subject_id,display_name,state,created_by,created_at_us,updated_at_us) VALUES('svc:delete:identity','identity','active','alice',1,1);"
      "INSERT INTO service_credentials(credential_id,credential_format_version,subject_id,tenant_id,state,verifier_version,salt,verifier,created_by,created_at_us,updated_at_us,revoked_by,revoked_at_us) SELECT tenant_id,1,'svc:delete:identity',tenant_id,'revoked',1,zeroblob(16),zeroblob(32),'alice',1,2,'alice',2 FROM tenants WHERE tenant_id IN ('delete-test','unrelated');"
      "INSERT INTO service_credential_events(credential_id,subject_id,tenant_id,event,from_state,to_state,generation,actor_subject_id,created_at_us) SELECT credential_id,subject_id,tenant_id,'revoked','active','revoked',1,'alice',2 FROM service_credentials;"
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,scope,manifest_sha256,final_revision,terminal_state,completed_at) VALUES('restore-delete','delete-test','tenant',zeroblob(32),1,'aborted',1);"
      "INSERT INTO fact_offline_restore_terminal_guard VALUES('restore-delete');"
      /* #1509: each graph's charged physical bytes go with its tenant. */
      "INSERT INTO fact_graphs (tenant_id,graph_id,storage_uri,storage_path,schema_version,owner_scope,sealed,created_at,updated_at) SELECT tenant_id,'charged','file:///charged','/charged',1,tenant_id,0,1,1 FROM tenants WHERE tenant_id IN ('delete-test','unrelated');"
      "INSERT INTO fact_physical_quota_graph_charges (tenant_id,graph_id,charged_bytes,updated_at) SELECT tenant_id,'charged',4096,1 FROM tenants WHERE tenant_id IN ('delete-test','unrelated');",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_set_tenant_sealed (store, "delete-test", TRUE), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db, "UPDATE tenants SET lifecycle_state='sealed',lifecycle_generation=lifecycle_generation+1,reconciliation_generation=reconciliation_generation+1 WHERE tenant_id='delete-test' AND lifecycle_state='legacy_unclassified'", NULL, NULL, NULL), ==, SQLITE_OK);
  gchar request[WYL_REQUEST_ID_STRING_BUF];
  g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
  g_auto (WylTenantDeleteRecord) record = {0};
  g_assert_cmpint (wyl_policy_store_tenant_delete_precheck (store, "__wr_default", "alice", TRUE, &record), ==, WYRELOG_E_POLICY);
  g_assert_cmpstr (record.error_code, ==, "tenant_builtin");
  wyl_tenant_delete_record_clear (&record);
  g_assert_cmpint (sqlite3_exec (db,
      "INSERT INTO roles(role_id,role_name) VALUES('site.delete.role','delete-role');"
      "INSERT INTO permissions(perm_id,perm_name,class) VALUES('site.delete.read','delete-read','basic');"
      "INSERT INTO role_memberships(subject_id,role_id,scope) VALUES('human-holder','site.delete.role','delete-test');"
      "INSERT INTO direct_permissions(subject_id,perm_id,scope) VALUES('svc:delete:holder','site.delete.read','delete-test');"
      "INSERT INTO permission_states(subject_id,perm_id,scope,state) VALUES('state-holder','site.delete.read','delete-test','dormant');",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_tenant_delete_precheck (store, "delete-test", "stranger", FALSE, &record), ==, WYRELOG_E_AUTH);
  g_assert_cmpint (wyl_policy_store_tenant_delete_precheck (store, "delete-test", "admin", TRUE, &record), ==, WYRELOG_E_BUSY);
  g_assert_cmpstr (record.error_code, ==, "tenant_delete_in_use");
  g_assert_nonnull (strstr (record.blockers, "human-holder:role:site.delete.role"));
  g_assert_nonnull (strstr (record.blockers, "svc:delete:holder:permission:site.delete.read"));
  g_assert_nonnull (strstr (record.blockers, "state-holder:state:site.delete.read"));
  wyl_tenant_delete_record_clear (&record);
  g_assert_cmpint (sqlite3_exec (db,
      "DELETE FROM role_memberships WHERE scope='delete-test';"
      "DELETE FROM direct_permissions WHERE scope='delete-test';"
      "DELETE FROM permission_states WHERE scope='delete-test';"
      "INSERT INTO role_memberships(subject_id,role_id,scope) VALUES('alice','site.delete.role','delete-test');"
      "INSERT INTO role_memberships(subject_id,role_id,scope) VALUES('alice','site.delete.role','unrelated');"
      "CREATE TEMP TRIGGER delete_fault BEFORE DELETE ON tenants BEGIN SELECT RAISE(ABORT,'injected'); END;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  /* Fault after purge/guard restoration rolls back rows and tombstone. */
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_tenant_delete_commit (store, "delete-test", "alice", request, FALSE, "none", &record), !=, WYRELOG_E_OK);
  wyl_policy_store_rollback_mutation (store);
  wyl_tenant_delete_record_clear (&record);
  gboolean membership = FALSE;
  g_assert_cmpint (wyl_policy_store_role_membership_exists (store, "alice", "site.delete.role", "delete-test", &membership), ==, WYRELOG_E_OK);
  g_assert_true (membership);
  g_assert_cmpint (wyl_policy_store_tenant_delete_read (store, "delete-test", &record), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (sqlite3_exec (db, "DROP TRIGGER delete_fault", NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_begin_mutation (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_tenant_delete_commit (store, "delete-test", "alice", request, FALSE, "none", &record), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_commit_mutation (store), ==, WYRELOG_E_OK);
  gboolean exists = TRUE;
  g_assert_cmpint (wyl_policy_store_tenant_exists (store, "delete-test", &exists), ==, WYRELOG_E_OK);
  g_assert_false (exists);
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT (SELECT count(*) FROM service_principals WHERE subject_id='svc:delete:identity'),"
      "(SELECT count(*) FROM service_credentials WHERE tenant_id='delete-test'),"
      "(SELECT count(*) FROM service_credential_events WHERE tenant_id='delete-test'),"
      "(SELECT count(*) FROM service_credentials WHERE tenant_id='unrelated'),"
      "(SELECT count(*) FROM fact_offline_restore_receipts WHERE tenant_id='delete-test'),"
      "(SELECT count(*) FROM audit_events WHERE action='tenant_delete' AND resource_id='delete-test'),"
      "(SELECT count(*) FROM fact_physical_quota_graph_charges WHERE tenant_id='delete-test'),"
      "(SELECT count(*) FROM fact_physical_quota_graph_charges WHERE tenant_id='unrelated')",
      -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  const gint expected[] = {1,0,0,1,0,1,0,1};
  for (guint j = 0; j < G_N_ELEMENTS (expected); j++)
    g_assert_cmpint (sqlite3_column_int (stmt, j), ==, expected[j]);
  sqlite3_finalize (stmt);
  /* Successful purge restores ordinary append-only guards. */
  g_assert_cmpint (sqlite3_exec (db, "DELETE FROM service_credential_events WHERE tenant_id='unrelated'", NULL, NULL, NULL), !=, SQLITE_OK);

  g_assert_cmpint (wyl_policy_store_role_membership_exists (store, "alice", "site.delete.role", "unrelated", &membership), ==, WYRELOG_E_OK);
  g_assert_true (membership);
  g_assert_cmpint (wyl_policy_store_grant_role_membership (store, "late-holder", "site.delete.role", "delete-test"), !=, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db, "DELETE FROM tenant_delete_journals", NULL, NULL, NULL), !=, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, "UPDATE tenant_delete_journals SET actor='other'", NULL, NULL, NULL), !=, SQLITE_OK);

  g_assert_cmpint (wyl_policy_store_create_tenant (store, "delete-test", "alice", &created), !=, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);

}


int
main (void)
{
  check_tenant_delete_schema ();
  check_tenant_delete_races ();
  gint rc;

  if ((rc = check_store_creates_authority_schema ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_restore_replacement_schema_closure ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_restore_replacement_zero_reconciliation_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_restore_promotion_trigger_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_restore_replacement_darwin_evidence_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_tenant_restore_replacement_darwin_evidence_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_restore_selected_predecessor_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_reads_fact_logical_operation_status ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_template_schema_creates_state_tables ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_invalid_args ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_gets_default_deployment_mode ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_manages_tenant_registry ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_manages_fact_graph_registry ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_refuses_graph_create_during_tenant_restore ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_provisions_fact_graph ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_fact_graph_materialization_state ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_seals_fact_graph_registry ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_unseals_only_the_reversible_population ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_unseal_loses_a_race_without_writing ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_fact_graph_registry_escapes ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_fact_graph_reserved_metadata ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_fact_graph_metadata_only ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_pins_fact_root_identity ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_sets_deployment_mode ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_handle_owns_policy_store ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_encrypted_policy_store_hardening_and_rotation ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_seeds_builtin_catalog ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_builtin_catalog_drift ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_builtin_catalog_upsert_drift ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_grants_role_permission ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_catalog_existence_probes ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_grants_role_inheritance ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_grants_role_membership ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_grants_direct_permission ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_reports_permission_planes ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_enforces_service_permission_planes ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_validates_service_permission_closure ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_analyzes_service_permission_closure ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_checks_effective_subject_permission ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_role_membership_mutation_rolls_back_on_event_failure ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_role_membership_revoke_rolls_back_on_event_failure ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_appends_direct_permission_event ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_direct_permission_mutation_rolls_back_on_event_failure ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_direct_permission_revoke_rolls_back_on_event_failure ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_sets_permission_state ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_appends_permission_state_event ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_applies_permission_state_transition ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_permission_state_transition_rejects_invalid_edge ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_permission_state_transition_rolls_back_event_failure ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_permission_state_transition_appends_audit ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_permission_state_transition_rolls_back_audit_failure ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_permission_state_transition_rejects_invalid_audit ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc =
      check_store_permission_state_transition_rolls_back_audit_conflict ())
      != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_sets_principal_state ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_get_principal_state_round_trip ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_failure_increments_counter ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_failure_transitions_to_locked ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_failure_survives_reopen ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_reset_principal_failure_counter ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_failure_sequential_race ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_unlock ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_failure_refuses_already_locked ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_failure_requires_mfa_required ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_transition_legal_edges ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_principal_failures_survive_logout_and_login ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_transition_illegal_noop ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_transition_lock_invariant ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_principal_authn_epoch_monotonic ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_login_precedence ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_apply_principal_login_folded_unlock ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_principal_states_legacy_schema_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_validate_principal_domain ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_validate_principal_domain_legacy_roundtrip ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_validate_principal_domain_open_time_reject ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_sets_session_state ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_appends_principal_event ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_appends_session_event ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_distinguishes_duplicate_events ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_appends_audit_event ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_iterates_audit_event ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_append_audit_event_is_idempotent ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_records_audit_intention ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_audit_intention_is_idempotent ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_marks_audit_intention_states ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_bad_audit_intentions ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_corrupt_audit_events ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_bad_direct_permission ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_rejects_bad_role_permission ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_applies_on_fresh_store ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_same_subject_is_idempotent ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_different_subject_is_refused ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_rejects_empty_subject ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_rejects_whitespace_subject ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_rejects_overlong_subject ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_seal_survives_reopen ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_legacy_skip_migration ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_bootstrap_admin_allow_skip_mfa_flag ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_audit_scope_rejects_cross_scope_privilege ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_audit_so_d_permission_taxonomy ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  if ((rc = check_store_subject_has_human_identity ()) != 0)
    return wyl_test_normalize_exit_status (rc);
  return wyl_test_normalize_exit_status (0);
}
