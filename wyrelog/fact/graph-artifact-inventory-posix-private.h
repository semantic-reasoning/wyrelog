/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

#include "fact/graph-artifact-inventory-private.h"
#include "fact/graph-artifact-main-transition-private.h"
#include "wyrelog/error.h"
#ifdef __APPLE__
#include "fact/graph-locator-private.h"
#endif

G_BEGIN_DECLS

#ifndef G_OS_WIN32
typedef wyrelog_error_t (*WylFactArtifactInventoryPosixRevalidate)
  (gpointer user_data);
typedef void (*WylFactArtifactInventoryPosixBeforeEnd)
  (gint graph_fd, gpointer user_data);

typedef struct
{
  WylFactArtifactMainTransitionSlot slot;
  WylFactArtifactInventoryIdentity identity;
} WylFactArtifactInventoryPosixOldPair;

/*
 * The one POSIX inventory scanner used by both the normal namespace and the
 * bounded main-transition provider.  Operation names are optional; when
 * supplied, their value-only evidence is captured in the same begin/end
 * directory epoch as the #622 snapshot.  They remain UNKNOWN_ENTRY anomalies
 * in that snapshot, so #623's exact-count inventory gate stays authoritative.
 */
wyrelog_error_t wyl_fact_artifact_inventory_posix_capture
  (gint graph_fd, guint64 owner, gint guard_fd, const gchar *stage_name,
    const gchar *rollback_name,
    WylFactArtifactInventoryPosixRevalidate revalidate,
    WylFactArtifactInventoryPosixBeforeEnd before_end, gpointer user_data,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionEntryEvidence
    out_entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_COUNT]);

/* Only the #623 provider may pass old_pair, after opening an exact locator
 * witness and revalidating it at both capture boundaries. This relaxes the
 * inventory anomaly classification only for that one observed old inode;
 * it does not authenticate the pair by itself. */
wyrelog_error_t wyl_fact_artifact_inventory_posix_capture_with_old_pair
  (gint graph_fd, guint64 owner, gint guard_fd, const gchar *stage_name,
    const gchar *rollback_name,
    const WylFactArtifactInventoryPosixOldPair *old_pair,
    WylFactArtifactInventoryPosixRevalidate revalidate,
    WylFactArtifactInventoryPosixBeforeEnd before_end, gpointer user_data,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionEntryEvidence
    out_entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_COUNT]);
#ifdef __APPLE__
/* The capture above with entry and slot identities minted through LENS, the
 * anchored graph directory's device lens: in recorded space after a remount
 * (#1303), so they compare with the journal's.  A live entry on the
 * recorded device aborts the capture with POLICY.  OLD_PAIR's witness is
 * matched in live space, so an active LENS with an OLD_PAIR is INVALID.
 * Directory and guard identities stay live. */
wyrelog_error_t wyl_fact_artifact_inventory_posix_capture_with_old_pair_lens
  (gint graph_fd, guint64 owner, gint guard_fd, const gchar *stage_name,
    const gchar *rollback_name,
    const WylFactArtifactInventoryPosixOldPair *old_pair,
    const WylFactGraphDarwinDeviceLens *lens,
    WylFactArtifactInventoryPosixRevalidate revalidate,
    WylFactArtifactInventoryPosixBeforeEnd before_end, gpointer user_data,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionEntryEvidence
    out_entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_COUNT]);
#endif
#endif

G_END_DECLS
