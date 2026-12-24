/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

#include "wyrelog/error.h"

G_BEGIN_DECLS;

#define WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_VERSION 1u
#define WYL_FACT_GRAPH_DARWIN_IDENTITY_KIND_FILEID64 1u
#define WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE 56u

/* Opaque durable bytes owned by the locator boundary.  Native Darwin
 * attribute structures, padding, and endianness never cross this type. */
typedef struct
{
  guint8 bytes[WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE];
} WylFactGraphDarwinOperationEvidence;

/* Parsed native observations are plain values so deterministic tests exercise
 * the same fail-closed classifier used after fstatfs/fgetattrlist. */
typedef struct
{
  gboolean apfs;
  gboolean local;
  gboolean returned_attributes;
  gboolean returned_capabilities;
  gboolean returned_volume_uuid;
  gboolean fileid64_valid;
  gboolean fileid64_supported;
  gboolean path_from_id_valid;
  gboolean path_from_id_supported;
  guint8 volume_uuid[16];
} WylFactGraphDarwinVolumeObservation;

typedef struct
{
  gboolean returned_attributes;
  gboolean returned_file_id;
  guint64 file_id;
} WylFactGraphDarwinFileIdObservation;

/* #1303: a remount can renumber a volume's st_dev.  An active lens maps the
 * journal's recorded device RECORDED to the graph directory's live device
 * LIVE.  It is a plain value so graph-locator-private.h, which already
 * includes this header, can embed it. */
typedef struct
{
  gboolean active;
  guint64 recorded;
  guint64 live;
} WylFactGraphDarwinDeviceLens;

/* What the anchor observes on a held graph directory descriptor. */
typedef struct
{
  WylFactGraphDarwinVolumeObservation volume;
  WylFactGraphDarwinFileIdObservation graph_file_id;
  guint64 graph_inode;
  guint64 graph_device;
  gboolean read_only;
  gboolean snapshot;
} WylFactGraphDarwinAnchorObservation;

gboolean wyl_fact_graph_darwin_operation_uuid_is_valid
  (const gchar * operation_uuid);
wyrelog_error_t wyl_fact_graph_darwin_volume_observation_validate
  (const WylFactGraphDarwinVolumeObservation * observation);
wyrelog_error_t wyl_fact_graph_darwin_file_id_observation_validate
  (const WylFactGraphDarwinFileIdObservation * observation);
wyrelog_error_t wyl_fact_graph_darwin_identity_pair_encode
  (const gchar * operation_uuid, const guint8 graph_volume_uuid[16],
    guint64 graph_file_id, const guint8 artifact_volume_uuid[16],
    guint64 artifact_file_id,
    WylFactGraphDarwinOperationEvidence * out_evidence);
wyrelog_error_t wyl_fact_graph_darwin_evidence_encode
  (const gchar * operation_uuid, const guint8 volume_uuid[16],
    guint64 graph_file_id, guint64 artifact_file_id,
    WylFactGraphDarwinOperationEvidence * out_evidence);
wyrelog_error_t wyl_fact_graph_darwin_evidence_decode
  (const guint8 * bytes, gsize length, const gchar * expected_operation_uuid,
    WylFactGraphDarwinOperationEvidence * out_evidence);
gboolean wyl_fact_graph_darwin_evidence_equal
  (const WylFactGraphDarwinOperationEvidence * left,
    const WylFactGraphDarwinOperationEvidence * right);
/* The evidence another operation on the same graph directory would carry
 * for another artifact: the volume and graph file IDs of SOURCE, which must
 * decode against SOURCE_OPERATION_UUID, with OPERATION_UUID and
 * ARTIFACT_FILE_ID in place of its own.  No I/O. */
wyrelog_error_t wyl_fact_graph_darwin_evidence_rebind
  (const WylFactGraphDarwinOperationEvidence * source,
    const gchar * source_operation_uuid, const gchar * operation_uuid,
    guint64 artifact_file_id,
    WylFactGraphDarwinOperationEvidence * out_evidence);
/* Proves OBSERVATION is the graph directory EVIDENCE (already decoded)
 * names: same volume UUID, same file ID, and that file ID is the inode.
 * Read-only and snapshot mounts and a zero recorded or live device refuse
 * with POLICY.  The lens is inactive when RECORDED_DEVICE is the live
 * device and active otherwise.  OUT_LENS is zeroed on every refusal.  No
 * I/O. */
wyrelog_error_t wyl_fact_graph_darwin_lens_classify
  (const WylFactGraphDarwinAnchorObservation * observation,
    const WylFactGraphDarwinOperationEvidence * evidence,
    guint64 recorded_device, WylFactGraphDarwinDeviceLens * out_lens);
/* Recorded space to live space: the recorded device becomes the live one;
 * any other value, or a NULL or inactive lens, passes unchanged.  Callers
 * pass only recorded-space values: a recorded value already on the live
 * device would come back looking like the graph's.  A caller that cannot
 * prove its value is recorded uses wyl_fact_graph_darwin_lens_to_live_exact
 * instead. */
guint64 wyl_fact_graph_darwin_lens_to_live
  (const WylFactGraphDarwinDeviceLens * lens, guint64 recorded_device);
/* Recorded space to live space for a value that must be recorded: with an
 * active lens only the recorded device is accepted, and becomes the live
 * one; any other value, the live device included, is refused with POLICY
 * and *OUT_LIVE_DEVICE is zero.  A NULL or inactive lens passes the value
 * unchanged.  A NULL OUT_LIVE_DEVICE is INVALID.  No I/O. */
wyrelog_error_t wyl_fact_graph_darwin_lens_to_live_exact
  (const WylFactGraphDarwinDeviceLens * lens, guint64 recorded_device,
    guint64 * out_live_device);
/* Live space to recorded space: the live device becomes the recorded one.
 * A live object on the recorded device is refused with POLICY, because its
 * identity would alias the graph's.  Any other value passes unchanged. */
wyrelog_error_t wyl_fact_graph_darwin_lens_to_recorded
  (const WylFactGraphDarwinDeviceLens * lens, guint64 live_device,
    guint64 * out_recorded_device);

#ifdef __APPLE__
/* Native capture and comparison query only held descriptors. */
wyrelog_error_t wyl_fact_graph_darwin_volume_preflight (gint directory_fd);
wyrelog_error_t wyl_fact_graph_darwin_evidence_capture
  (gint graph_directory_fd, gint artifact_fd, const gchar * operation_uuid,
    WylFactGraphDarwinOperationEvidence * out_evidence);
wyrelog_error_t wyl_fact_graph_darwin_evidence_compare
  (gint graph_directory_fd, gint artifact_fd, const gchar * operation_uuid,
    const WylFactGraphDarwinOperationEvidence * expected_evidence);
/* Raw observation of GRAPH_DIRECTORY_FD for the lens classifier; only
 * system call failures are reported here. */
wyrelog_error_t wyl_fact_graph_darwin_anchor_observe
  (gint graph_directory_fd,
    WylFactGraphDarwinAnchorObservation * out_observation);
#endif

G_END_DECLS;
