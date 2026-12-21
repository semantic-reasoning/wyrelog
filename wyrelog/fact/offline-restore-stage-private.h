/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

#include "fact/graph-artifact-inventory-private.h"
#include "fact/graph-locator-private.h"
#ifdef __APPLE__
#include "fact/offline-restore-journal-private.h"
#endif
#include "fact/root-writer-lease-private.h"
#include "wyrelog/error.h"

G_BEGIN_DECLS

typedef struct WylFactOfflineRestoreStage WylFactOfflineRestoreStage;
typedef struct WylFactOfflineRestoreStageReader
    WylFactOfflineRestoreStageReader;

/* Reopen a completed, operation-named stage using its journal-persisted
 * identity. Resolver, directory, and root lease are borrowed and must remain
 * alive for the reader. The opaque reader exposes bounded reads only; it does
 * not expose a path/native handle or any mutation operation. POSIX/macOS are
 * supported. Windows returns WYRELOG_E_POLICY until the journal persists the
 * native creator evidence, and does so before inspecting the filesystem.
 * It validates stage identity, path binding, security metadata, and stable
 * size, but does not prove content integrity or immutability against external
 * same-size writes. Callers must validate the bytes they consume (including
 * any required digest/schema checks). On POSIX/macOS each open/revalidation
 * also refuses operation-derived WAL, WAL-checkpoint, and WAL-recovery
 * sidecars; this is a point-in-time check, not a lock against external writers.
 * Calls are single-threaded and non-reentrant. */
wyrelog_error_t wyl_fact_offline_restore_stage_reader_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *writer_lease, const gchar *operation_uuid,
    const WylFactArtifactInventoryIdentity *expected_identity,
    WylFactOfflineRestoreStageReader **out_reader);
wyrelog_error_t wyl_fact_offline_restore_stage_reader_revalidate
  (WylFactOfflineRestoreStageReader *reader);
wyrelog_error_t wyl_fact_offline_restore_stage_reader_get_size
  (WylFactOfflineRestoreStageReader *reader, guint64 *out_size);
wyrelog_error_t wyl_fact_offline_restore_stage_reader_read_at
  (WylFactOfflineRestoreStageReader *reader, guint64 offset,
    guint8 *buffer, gsize length, gsize *out_bytes_read);
/* Verify journal-supplied size and SHA-256 over the complete stage using only
 * bounded reads through this identity-bound reader. This proves the bytes
 * observed during this call, not immunity from a later same-size write. It
 * does not load or mutate the journal, inspect database metadata, or authorize
 * replay or publication. */
wyrelog_error_t wyl_fact_offline_restore_stage_reader_verify_content
  (WylFactOfflineRestoreStageReader *reader, guint64 expected_bytes,
    const gchar *expected_checksum);
void wyl_fact_offline_restore_stage_reader_free
  (WylFactOfflineRestoreStageReader *reader);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylFactOfflineRestoreStageReader,
    wyl_fact_offline_restore_stage_reader_free)

/* Create an operation-named destination stage under a separately held
 * destination writer lease. Resolver, directory, and lease are borrowed and
 * must outlive the capability. No path or native handle is exposed.
 * |expected_bytes| is logical file length, not allocated storage size.
 * |expected_checksum| is sha256: followed by 64 lowercase hex digits; its
 * value is copied. The caller must authenticate the manifest, bind these
 * values to the destination, retain sealed/drained lifecycle authority, and
 * sequence durable journal ownership before using this primitive.
 * All operations are single-threaded and non-reentrant. */
wyrelog_error_t wyl_fact_offline_restore_stage_new
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *writer_lease, const gchar *operation_uuid,
    guint64 expected_bytes, const gchar *expected_checksum,
    WylFactOfflineRestoreStage **out_stage);

/* Writes one complete sequential chunk. |offset| must equal the number of
 * bytes already accepted and the total may not exceed |expected_bytes|; any
 * short/error write terminally fails the stage. Callers must set
 * |expected_bytes| from the validated artifact-size contract before admitting
 * this capability. Finalization succeeds only after exactly that many bytes. */
wyrelog_error_t wyl_fact_offline_restore_stage_write
  (WylFactOfflineRestoreStage *stage, guint64 offset,
    const guint8 *bytes, gsize length);

/* Adapter for a backup-source sink or another authenticated stream producer.
 * |user_data| is the stage. This never finalizes: the caller may finalize only
 * after the producer succeeds, including its final authority checks. */
wyrelog_error_t wyl_fact_offline_restore_stage_sink
  (guint64 offset, const guint8 *bytes, gsize length, gpointer user_data);

/* Revalidates both destination authority and the held stage identity. */
wyrelog_error_t wyl_fact_offline_restore_stage_revalidate
  (WylFactOfflineRestoreStage *stage);

/* Checks the stream checksum, flushes file and directory, then verifies exact
 * length and checksum by bounded readback from the held descriptor. Returns
 * byte count and identity only after final size/authority checks; all supplied
 * outputs are cleared on failure. Any finalize attempt consumes a live stage,
 * including invalid output arguments. Failure leaves a recovery-owned orphan.
 * Readback proves observed content, not immunity to subsequent mutation. This
 * does not validate database metadata/schema/replay, authenticate a manifest,
 * set journal verification flags, or authorize publication. */
wyrelog_error_t wyl_fact_offline_restore_stage_finalize
  (WylFactOfflineRestoreStage *stage, guint64 *out_bytes_written,
    WylFactArtifactInventoryIdentity *out_identity);

void wyl_fact_offline_restore_stage_free (WylFactOfflineRestoreStage *stage);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylFactOfflineRestoreStage,
    wyl_fact_offline_restore_stage_free)

#ifdef __APPLE__
/* #1303: anchors DIRECTORY, just opened, to the device GRAPH's journal
 * identities were recorded on, proven by the EVIDENCE of PROVISIONING_UUID.
 * Call before any pair, witness, provider, reader or stage is opened from
 * DIRECTORY.  A graph with no recorded identity anchors nothing; identities
 * on two devices are refused with POLICY.  Abort of such a journal has its
 * own rule and does not use this. */
wyrelog_error_t wyl_fact_offline_restore_darwin_anchor_graph
  (WylFactGraphDirectory *directory,
    const WylFactOfflineRestoreJournalGraph *graph,
    const gchar *provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *evidence);
#endif

G_END_DECLS
