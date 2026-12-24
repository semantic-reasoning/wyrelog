/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "test-exit-status.h"
#include <glib.h>
#include <string.h>

#include "fact/graph-locator-darwin-private.h"

static const gchar operation_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070544";

static WylFactGraphDarwinOperationEvidence
valid_evidence (void)
{
  const guint8 volume_uuid[16] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  };
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      volume_uuid, G_GUINT64_CONSTANT (0x0102030405060708),
      G_GUINT64_CONSTANT (0x1112131415161718), &evidence), ==,
      WYRELOG_E_OK);
  return evidence;
}

static void
test_golden_encoding (void)
{
  const guint8 expected[WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE] = {
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x01, 0x89, 0x0f, 0x47, 0x3c, 0x4b, 0x7c, 0xc2,
    0xb8, 0xc4, 0xdc, 0x0c, 0x0c, 0x07, 0x05, 0x44,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
  };
  WylFactGraphDarwinOperationEvidence evidence = valid_evidence ();
  g_assert_cmpmem (evidence.bytes, sizeof evidence.bytes, expected,
      sizeof expected);

  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (evidence.bytes,
      sizeof evidence.bytes, operation_uuid, &decoded), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_graph_darwin_evidence_equal (&evidence, &decoded));
}

static void
assert_decode_rejected (const guint8 *bytes, gsize length,
    const gchar *expected_operation_uuid)
{
  WylFactGraphDarwinOperationEvidence decoded;
  memset (&decoded, 0xa5, sizeof decoded);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (bytes, length,
      expected_operation_uuid, &decoded), ==, WYRELOG_E_POLICY);
  const WylFactGraphDarwinOperationEvidence zero = { 0 };
  g_assert_cmpmem (&decoded, sizeof decoded, &zero, sizeof zero);
}

static void
test_strict_decode (void)
{
  WylFactGraphDarwinOperationEvidence evidence = valid_evidence ();

  assert_decode_rejected (evidence.bytes, sizeof evidence.bytes - 1,
      operation_uuid);
  guint8 trailing[sizeof evidence.bytes + 1];
  memcpy (trailing, evidence.bytes, sizeof evidence.bytes);
  trailing[sizeof evidence.bytes] = 0;
  assert_decode_rejected (trailing, sizeof trailing, operation_uuid);

  const gsize offsets[] = { 3, 7, 24, 40, 48 };
  for (gsize i = 0; i < G_N_ELEMENTS (offsets); i++) {
    WylFactGraphDarwinOperationEvidence malformed = evidence;
    if (offsets[i] == 24)
      memset (malformed.bytes + 24, 0, 16);
    else if (offsets[i] == 40 || offsets[i] == 48)
      memset (malformed.bytes + offsets[i], 0, 8);
    else
      malformed.bytes[offsets[i]]++;
    assert_decode_rejected (malformed.bytes, sizeof malformed.bytes,
        operation_uuid);
  }

  WylFactGraphDarwinOperationEvidence equal_ids = evidence;
  memcpy (equal_ids.bytes + 48, equal_ids.bytes + 40, 8);
  assert_decode_rejected (equal_ids.bytes, sizeof equal_ids.bytes,
      operation_uuid);

  WylFactGraphDarwinOperationEvidence invalid_version = evidence;
  invalid_version.bytes[14] = 0x6c;
  assert_decode_rejected (invalid_version.bytes, sizeof invalid_version.bytes,
      operation_uuid);
  WylFactGraphDarwinOperationEvidence invalid_variant = evidence;
  invalid_variant.bytes[16] = 0x38;
  assert_decode_rejected (invalid_variant.bytes, sizeof invalid_variant.bytes,
      operation_uuid);
  assert_decode_rejected (evidence.bytes, sizeof evidence.bytes,
      "01890f47-3c4b-7cc2-b8c4-dc0c0c070545");
}

static void
test_encode_rejects_invalid_fields (void)
{
  guint8 volume_uuid[16] = { 0 };
  WylFactGraphDarwinOperationEvidence evidence;
  memset (&evidence, 0xa5, sizeof evidence);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      volume_uuid, 1, 2, &evidence), ==, WYRELOG_E_INVALID);
  const WylFactGraphDarwinOperationEvidence zero = { 0 };
  g_assert_cmpmem (&evidence, sizeof evidence, &zero, sizeof zero);

  volume_uuid[0] = 1;
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      volume_uuid, 0, 2, &evidence), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      volume_uuid, 1, 0, &evidence), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      volume_uuid, 1, 1, &evidence), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (
        "01890f47-3c4b-6cc2-b8c4-dc0c0c070544", volume_uuid, 1, 2,
        &evidence), ==, WYRELOG_E_INVALID);
}

/* #1303 U5-8: the old ACTIVE evidence is rebuilt from the replacement's
 * volume and graph identifiers, the old operation and the old main's file ID
 * once selection has deleted the record that held it. */
static void
test_rebind (void)
{
  static const gchar other_uuid[] = "01890f47-3c4b-7cc2-b8c4-dc0c0c070545";
  const guint8 volume_uuid[16] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  };
  const guint64 artifact = G_GUINT64_CONSTANT (0x2122232425262728);
  WylFactGraphDarwinOperationEvidence source = valid_evidence ();
  /* The golden encoding with the other operation and the new artifact. */
  const guint8 expected[WYL_FACT_GRAPH_DARWIN_OPERATION_EVIDENCE_SIZE] = {
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x01, 0x89, 0x0f, 0x47, 0x3c, 0x4b, 0x7c, 0xc2,
    0xb8, 0xc4, 0xdc, 0x0c, 0x0c, 0x07, 0x05, 0x45,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
  };

  WylFactGraphDarwinOperationEvidence rebound = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      operation_uuid, other_uuid, artifact, &rebound), ==, WYRELOG_E_OK);
  g_assert_cmpmem (rebound.bytes, sizeof rebound.bytes, expected,
      sizeof expected);

  /* Rebinding back to the source operation and artifact is the identity. */
  WylFactGraphDarwinOperationEvidence back = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&rebound,
      other_uuid, operation_uuid, G_GUINT64_CONSTANT (0x1112131415161718),
      &back), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_graph_darwin_evidence_equal (&back, &source));

  const WylFactGraphDarwinOperationEvidence zero = { 0 };
  /* The source must decode against the operation it claims. */
  memset (&rebound, 0xa5, sizeof rebound);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      other_uuid, other_uuid, artifact, &rebound), ==, WYRELOG_E_POLICY);
  g_assert_cmpmem (&rebound, sizeof rebound, &zero, sizeof zero);

  WylFactGraphDarwinOperationEvidence malformed = source;
  memset (malformed.bytes + 24, 0, 16);
  memset (&rebound, 0xa5, sizeof rebound);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&malformed,
      operation_uuid, other_uuid, artifact, &rebound), ==, WYRELOG_E_POLICY);
  g_assert_cmpmem (&rebound, sizeof rebound, &zero, sizeof zero);

  /* The rebuilt fields obey the encoder's rules. */
  memset (&rebound, 0xa5, sizeof rebound);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      operation_uuid, other_uuid, 0, &rebound), ==, WYRELOG_E_INVALID);
  g_assert_cmpmem (&rebound, sizeof rebound, &zero, sizeof zero);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      operation_uuid, other_uuid, G_GUINT64_CONSTANT (0x0102030405060708),
      &rebound), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      operation_uuid, "01890f47-3c4b-6cc2-b8c4-dc0c0c070545", artifact,
      &rebound), ==, WYRELOG_E_INVALID);
  g_assert_cmpmem (&rebound, sizeof rebound, &zero, sizeof zero);

  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (NULL,
      operation_uuid, other_uuid, artifact, &rebound), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source, NULL,
      other_uuid, artifact, &rebound), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      operation_uuid, NULL, artifact, &rebound), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_rebind (&source,
      operation_uuid, other_uuid, artifact, NULL), ==, WYRELOG_E_INVALID);
}

static WylFactGraphDarwinVolumeObservation
valid_volume_observation (void)
{
  WylFactGraphDarwinVolumeObservation observation = {
    .apfs = TRUE,
    .local = TRUE,
    .returned_attributes = TRUE,
    .returned_capabilities = TRUE,
    .returned_volume_uuid = TRUE,
    .fileid64_valid = TRUE,
    .fileid64_supported = TRUE,
    .path_from_id_valid = TRUE,
    .path_from_id_supported = TRUE,
  };
  observation.volume_uuid[0] = 1;
  return observation;
}

static void
test_native_observation_classifier (void)
{
  WylFactGraphDarwinVolumeObservation observation =
      valid_volume_observation ();
  g_assert_cmpint (wyl_fact_graph_darwin_volume_observation_validate
        (&observation), ==, WYRELOG_E_OK);
  gboolean *requirements[] = {
    &observation.apfs,
    &observation.local,
    &observation.returned_attributes,
    &observation.returned_capabilities,
    &observation.returned_volume_uuid,
    &observation.fileid64_valid,
    &observation.fileid64_supported,
    &observation.path_from_id_valid,
    &observation.path_from_id_supported,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (requirements); i++) {
    *requirements[i] = FALSE;
    g_assert_cmpint (wyl_fact_graph_darwin_volume_observation_validate
          (&observation), ==, WYRELOG_E_POLICY);
    *requirements[i] = TRUE;
  }
  memset (observation.volume_uuid, 0, sizeof observation.volume_uuid);
  g_assert_cmpint (wyl_fact_graph_darwin_volume_observation_validate
        (&observation), ==, WYRELOG_E_POLICY);

  WylFactGraphDarwinFileIdObservation file_id = {
    .returned_attributes = TRUE,
    .returned_file_id = TRUE,
    .file_id = 1,
  };
  g_assert_cmpint (wyl_fact_graph_darwin_file_id_observation_validate
        (&file_id), ==, WYRELOG_E_OK);
  file_id.returned_attributes = FALSE;
  g_assert_cmpint (wyl_fact_graph_darwin_file_id_observation_validate
        (&file_id), ==, WYRELOG_E_POLICY);
  file_id.returned_attributes = TRUE;
  file_id.returned_file_id = FALSE;
  g_assert_cmpint (wyl_fact_graph_darwin_file_id_observation_validate
        (&file_id), ==, WYRELOG_E_POLICY);
  file_id.returned_file_id = TRUE;
  file_id.file_id = 0;
  g_assert_cmpint (wyl_fact_graph_darwin_file_id_observation_validate
        (&file_id), ==, WYRELOG_E_POLICY);
}

static void
test_cross_volume_rejected (void)
{
  guint8 graph_volume[16] = { 1 };
  guint8 artifact_volume[16] = { 2 };
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_identity_pair_encode (operation_uuid,
      graph_volume, 1, artifact_volume, 2, &evidence), ==, WYRELOG_E_POLICY);
  memcpy (artifact_volume, graph_volume, sizeof graph_volume);
  g_assert_cmpint (wyl_fact_graph_darwin_identity_pair_encode (operation_uuid,
      graph_volume, 1, artifact_volume, 2, &evidence), ==, WYRELOG_E_OK);
}

/* #1303: a remount can renumber st_dev while the APFS volume UUID and the
 * graph directory's file ID stay put.  The anchor ties the journal's
 * recorded device R to the live device N only on that evidence. */
static const guint64 recorded_device = 0x1000017;
static const guint64 live_device = 0x1000023;
static const guint64 graph_file_id = G_GUINT64_CONSTANT (0x0102030405060708);

static WylFactGraphDarwinAnchorObservation
valid_anchor_observation (guint64 graph_device)
{
  WylFactGraphDarwinAnchorObservation observation = {
    .volume = valid_volume_observation (),
    .graph_file_id = {
      .returned_attributes = TRUE,
      .returned_file_id = TRUE,
      .file_id = graph_file_id,
    },
    .graph_inode = graph_file_id,
    .graph_device = graph_device,
  };
  for (gsize i = 0; i < sizeof observation.volume.volume_uuid; i++)
    observation.volume.volume_uuid[i] = (guint8) (0x10 + i);
  return observation;
}

static void
assert_lens_refused (const WylFactGraphDarwinAnchorObservation *observation,
    const WylFactGraphDarwinOperationEvidence *evidence, guint64 recorded)
{
  WylFactGraphDarwinDeviceLens lens;
  memset (&lens, 0xa5, sizeof lens);
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (observation,
      evidence, recorded, &lens), ==, WYRELOG_E_POLICY);
  static const WylFactGraphDarwinDeviceLens zero = { 0 };
  g_assert_cmpmem (&lens, sizeof lens, &zero, sizeof zero);
}

static void
test_lens_same_device_inactive (void)
{
  WylFactGraphDarwinOperationEvidence evidence = valid_evidence ();
  WylFactGraphDarwinAnchorObservation observation =
      valid_anchor_observation (recorded_device);
  WylFactGraphDarwinDeviceLens lens;
  memset (&lens, 0xa5, sizeof lens);
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation,
      &evidence, recorded_device, &lens), ==, WYRELOG_E_OK);
  g_assert_false (lens.active);

  /* An inactive lens leaves every device unchanged in both directions. */
  const guint64 devices[] = { recorded_device, live_device, 7 };
  for (gsize i = 0; i < G_N_ELEMENTS (devices); i++) {
    g_assert_cmpuint (wyl_fact_graph_darwin_lens_to_live (&lens, devices[i]),
        ==, devices[i]);
    guint64 out = 0;
    g_assert_cmpint (wyl_fact_graph_darwin_lens_to_recorded (&lens,
        devices[i], &out), ==, WYRELOG_E_OK);
    g_assert_cmpuint (out, ==, devices[i]);
    g_assert_cmpuint (wyl_fact_graph_darwin_lens_to_live (NULL, devices[i]),
        ==, devices[i]);
    out = 0;
    g_assert_cmpint (wyl_fact_graph_darwin_lens_to_recorded (NULL,
        devices[i], &out), ==, WYRELOG_E_OK);
    g_assert_cmpuint (out, ==, devices[i]);
  }
}

static void
test_lens_rebase_maps_devices (void)
{
  WylFactGraphDarwinOperationEvidence evidence = valid_evidence ();
  WylFactGraphDarwinAnchorObservation observation =
      valid_anchor_observation (live_device);
  WylFactGraphDarwinDeviceLens lens = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation,
      &evidence, recorded_device, &lens), ==, WYRELOG_E_OK);
  g_assert_true (lens.active);
  g_assert_cmpuint (lens.recorded, ==, recorded_device);
  g_assert_cmpuint (lens.live, ==, live_device);

  /* Recorded space to live space: R becomes N, anything else stays. */
  g_assert_cmpuint (wyl_fact_graph_darwin_lens_to_live (&lens,
      recorded_device), ==, live_device);
  g_assert_cmpuint (wyl_fact_graph_darwin_lens_to_live (&lens, live_device),
      ==, live_device);
  g_assert_cmpuint (wyl_fact_graph_darwin_lens_to_live (&lens, 7), ==, 7);
  g_assert_cmpuint (wyl_fact_graph_darwin_lens_to_live (&lens, 0), ==, 0);

  /* Live space to recorded space: N becomes R, anything else stays. */
  guint64 out = 0;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_to_recorded (&lens,
      live_device, &out), ==, WYRELOG_E_OK);
  g_assert_cmpuint (out, ==, recorded_device);
  out = 0;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_to_recorded (&lens, 7, &out),
      ==, WYRELOG_E_OK);
  g_assert_cmpuint (out, ==, 7);

  /* A live object on R cannot be minted: it would alias the graph. */
  out = 0xa5;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_to_recorded (&lens,
      recorded_device, &out), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (out, ==, 0);

  g_assert_cmpint (wyl_fact_graph_darwin_lens_to_recorded (&lens,
      live_device, NULL), ==, WYRELOG_E_INVALID);
}

/* The fallible form admits only R under an active lens; a NULL or
 * inactive lens passes every value. */
static void
test_lens_to_live_exact (void)
{
  WylFactGraphDarwinOperationEvidence evidence = valid_evidence ();
  WylFactGraphDarwinAnchorObservation observation =
      valid_anchor_observation (live_device);
  WylFactGraphDarwinDeviceLens lens = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation,
      &evidence, recorded_device, &lens), ==, WYRELOG_E_OK);
  g_assert_true (lens.active);
  guint64 out = 0;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_to_live_exact (&lens,
      recorded_device, &out), ==, WYRELOG_E_OK);
  g_assert_cmpuint (out, ==, live_device);
  const guint64 refused[] = { live_device, 7, 0 };
  for (gsize i = 0; i < G_N_ELEMENTS (refused); i++) {
    out = 0xa5;
    g_assert_cmpint (wyl_fact_graph_darwin_lens_to_live_exact (&lens,
        refused[i], &out), ==, WYRELOG_E_POLICY);
    g_assert_cmpuint (out, ==, 0);
  }

  WylFactGraphDarwinDeviceLens inactive = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation,
      &evidence, live_device, &inactive), ==, WYRELOG_E_OK);
  g_assert_false (inactive.active);
  const guint64 passed[] = { live_device, 7 };
  for (gsize i = 0; i < G_N_ELEMENTS (passed); i++) {
    out = 0xa5;
    g_assert_cmpint (wyl_fact_graph_darwin_lens_to_live_exact (&inactive,
        passed[i], &out), ==, WYRELOG_E_OK);
    g_assert_cmpuint (out, ==, passed[i]);
    out = 0xa5;
    g_assert_cmpint (wyl_fact_graph_darwin_lens_to_live_exact (NULL,
        passed[i], &out), ==, WYRELOG_E_OK);
    g_assert_cmpuint (out, ==, passed[i]);
  }

  g_assert_cmpint (wyl_fact_graph_darwin_lens_to_live_exact (&lens,
      recorded_device, NULL), ==, WYRELOG_E_INVALID);
}

static void
test_lens_refusals (void)
{
  WylFactGraphDarwinOperationEvidence evidence = valid_evidence ();
  const guint64 graph_devices[] = { recorded_device, live_device };
  for (gsize i = 0; i < G_N_ELEMENTS (graph_devices); i++) {
    const guint64 device = graph_devices[i];
    WylFactGraphDarwinAnchorObservation observation =
        valid_anchor_observation (device);

    observation.volume.volume_uuid[15] ^= 1;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);

    observation.graph_file_id.file_id++;
    observation.graph_inode++;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);

    observation.graph_inode++;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);

    assert_lens_refused (&observation, &evidence, 0);

    observation.graph_device = 0;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);

    /* Read-only and snapshot mounts refuse whether or not the lens would
     * activate. */
    observation.read_only = TRUE;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);
    observation.snapshot = TRUE;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);

    /* The native gates still apply. */
    observation.volume.apfs = FALSE;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);
    observation.graph_file_id.returned_file_id = FALSE;
    assert_lens_refused (&observation, &evidence, recorded_device);
    observation = valid_anchor_observation (device);

    /* Evidence that did not decode is all zero and cannot match. */
    const WylFactGraphDarwinOperationEvidence zero = { 0 };
    assert_lens_refused (&observation, &zero, recorded_device);
  }

  WylFactGraphDarwinAnchorObservation observation =
      valid_anchor_observation (live_device);
  WylFactGraphDarwinDeviceLens lens;
  memset (&lens, 0xa5, sizeof lens);
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (NULL, &evidence,
      recorded_device, &lens), ==, WYRELOG_E_INVALID);
  static const WylFactGraphDarwinDeviceLens zero = { 0 };
  g_assert_cmpmem (&lens, sizeof lens, &zero, sizeof zero);
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation, NULL,
      recorded_device, &lens), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation,
      &evidence, recorded_device, NULL), ==, WYRELOG_E_INVALID);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact/darwin-evidence/golden-encoding",
      test_golden_encoding);
  g_test_add_func ("/fact/darwin-evidence/strict-decode",
      test_strict_decode);
  g_test_add_func ("/fact/darwin-evidence/encode-rejects-invalid-fields",
      test_encode_rejects_invalid_fields);
  g_test_add_func ("/fact/darwin-evidence/rebind", test_rebind);
  g_test_add_func ("/fact/darwin-evidence/native-observation-classifier",
      test_native_observation_classifier);
  g_test_add_func ("/fact/darwin-evidence/cross-volume-rejected",
      test_cross_volume_rejected);
  g_test_add_func ("/fact/darwin-evidence/lens-same-device-inactive",
      test_lens_same_device_inactive);
  g_test_add_func ("/fact/darwin-evidence/lens-rebase-maps-devices",
      test_lens_rebase_maps_devices);
  g_test_add_func ("/fact/darwin-evidence/lens-refusals",
      test_lens_refusals);
  g_test_add_func ("/fact/darwin-evidence/lens-to-live-exact",
      test_lens_to_live_exact);
  return wyl_test_normalize_exit_status (g_test_run ());
}
