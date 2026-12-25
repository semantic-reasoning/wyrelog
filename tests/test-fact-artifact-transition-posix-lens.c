/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#endif
#include "test-exit-status.h"

#include <glib.h>

#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "darwin-foreign-owner.h"
#include "fact-test-support.h"
#include "fact/graph-artifact-inventory-posix-private.h"
#include "fact/graph-artifact-main-transition-private.h"
#include "fact/graph-artifact-transition-names-private.h"
#include "fact/graph-artifact-transition-posix-private.h"
#include "fact/graph-locator-private.h"
#include "fact/offline-restore-stage-private.h"
#include "fact/root-writer-lease-private.h"

/*
 * #1303: after a remount the journal's identities carry the recorded device
 * R while every live st_dev reads N.  On an anchored graph directory the
 * provider and the restore stage mint entry identities in R, so capture,
 * the model and execute agree with the journal.  The fake R below models
 * the remount; the volume UUID and every file ID stay put.
 */

#define MT(name) WYL_FACT_ARTIFACT_MAIN_TRANSITION_ ## name

typedef WylFactArtifactInventoryIdentity Identity;
typedef WylFactArtifactMainTransitionObservation Observation;

static const gchar operation_uuid[] = "018f1a2b-3c4d-7e5f-8a9b-0c1d2e3f4a5b";
static const gchar provisioning_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070544";
static const gchar payload[] = "restore payload";
#define PAYLOAD_CHECKSUM \
  "sha256:d89c09dbdbf32efe0a8d5f3693c6ae897d3a5ba818962db9d8d5dc052f767e2b"

typedef struct
{
  gchar *root;
  WylFactRootWriterLease *lease;
  WylFactGraphResolver resolver;
  WylFactGraphLocator locator;
  WylFactGraphDirectory directory;
  WylFactArtifactTransitionNames names;
  WylFactGraphDarwinOperationEvidence evidence;
  Identity live_main;
  guint64 recorded;
} Fixture;

static void
fixture_init (Fixture *f, const gchar *tag)
{
  g_autoptr (GError) error = NULL;
  memset (f, 0, sizeof *f);
  f->resolver = (WylFactGraphResolver) WYL_FACT_GRAPH_RESOLVER_INIT;
  f->directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  f->root = wyl_test_make_secure_fact_root (tag, &error);
  g_assert_no_error (error);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f->root, &f->lease),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (f->root, &f->resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&f->locator, "tenant",
      "graph"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&f->resolver,
      &f->locator, TRUE, &f->directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_artifact_transition_names_derive (operation_uuid,
      &f->names), ==, WYRELOG_E_OK);
  gint lock = openat (f->directory.graph_fd,
          WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME,
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
  g_assert_cmpint (lock, >=, 0);
  close (lock);
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_create_darwin_provisioned_final
        (&f->directory, provisioning_uuid, &f->evidence, &final), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (write (final.fd, "provisioned", 11), ==, 11);
  struct stat status;
  g_assert_cmpint (fstat (final.fd, &status), ==, 0);
  f->live_main = (Identity) {
    .domain = (guint64) status.st_dev, .object = (guint64) status.st_ino,
  };
  wyl_fact_graph_regular_file_clear (&final);
  f->recorded = f->directory.graph_device ^ G_GUINT64_CONSTANT (0x5a000000);
}

static void
fixture_clear (Fixture *f)
{
  wyl_fact_artifact_transition_posix_set_entry_lens_bypass_for_test (FALSE);
  wyl_fact_artifact_transition_names_clear (&f->names);
  wyl_fact_graph_directory_clear (&f->directory);
  wyl_fact_graph_locator_clear (&f->locator);
  wyl_fact_graph_resolver_clear (&f->resolver);
  wyl_fact_root_writer_lease_release (f->lease);
  g_clear_pointer (&f->root, g_free);
}

static Identity
recorded (const Fixture *f, const Identity *live)
{
  Identity identity = *live;
  identity.domain = f->recorded;
  return identity;
}

/* The stage, written and finalized through the restore stage, which reports
 * the identity the journal will bind. */
static Identity
stage_create (Fixture *f)
{
  g_autoptr (WylFactOfflineRestoreStage) stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&f->resolver,
      &f->directory, f->lease, operation_uuid, strlen (payload),
      PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) payload, strlen (payload)), ==, WYRELOG_E_OK);
  guint64 written = 0;
  Identity identity = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &written,
      &identity), ==, WYRELOG_E_OK);
  return identity;
}

static Identity
live_stage (Fixture *f)
{
  struct stat status;
  g_assert_cmpint (fstatat (f->directory.graph_fd, f->names.stage, &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  return (Identity) {
           .domain = (guint64) status.st_dev,
           .object = (guint64) status.st_ino,
  };
}

static WylFactArtifactTransitionPosix *
provider_open (Fixture *f)
{
  WylFactArtifactTransitionPosixCapability capability = {
    .no_replace_supported = TRUE,
    .directory_flush = MT (DURABILITY_PROVEN),
  };
  WylFactArtifactTransitionPosix *provider = NULL;
  g_assert_cmpint (wyl_fact_artifact_transition_posix_open (&f->resolver,
      &f->directory, f->lease, operation_uuid, &capability, &provider), ==,
      WYRELOG_E_OK);
  return provider;
}

/* The rollback's capture, admit and RETIRE_STAGE authorization. */
static wyrelog_error_t
authorize_retire (WylFactArtifactTransitionPosix *provider,
    const Identity *main, const Identity *stage, Observation *out_before)
{
  WylFactArtifactTransitionPosixLifecycle lifecycle = { .sealed = TRUE };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  wyrelog_error_t rc = wyl_fact_artifact_transition_posix_capture (provider,
          &lifecycle, &snapshot, out_before);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = operation_uuid,
    .directory_identity = out_before->directory_identity,
    .lease_identity = out_before->lease_identity,
    .expected_main_identity = *main,
    .staged_main_identity = *stage,
    .resume_forbidden = TRUE,
  };
  WylFactArtifactMainTransitionResult result = { 0 };
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          out_before, &result, &transition);
  if (rc == WYRELOG_E_OK
      && (transition == NULL || result.state != MT (STATE_READY)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_main_transition_authorize (transition,
            MT (OP_RETIRE_STAGE), out_before, &result);
  if (rc == WYRELOG_E_OK && result.refusal != MT (REFUSAL_NONE))
    rc = WYRELOG_E_POLICY;
  return rc;
}

/* Unanchored, the journal's R identities are foreign: today's refusal. */
static void
test_unanchored_refused (void)
{
  Fixture f;
  fixture_init (&f, "transition-lens-unanchored-XXXXXX");
  Identity stage = stage_create (&f);
  g_assert_cmpuint (stage.domain, ==, f.directory.graph_device);
  Identity main = recorded (&f, &f.live_main);
  Identity staged = recorded (&f, &stage);
  WylFactArtifactTransitionPosix *provider = provider_open (&f);
  Observation before = { 0 };
  g_assert_cmpint (authorize_retire (provider, &main, &staged, &before), ==,
      WYRELOG_E_POLICY);
  wyl_fact_artifact_transition_posix_free (provider);
  fixture_clear (&f);
}

/* Anchored: the stage, capture, the model and execute all agree in R. */
static void
test_anchored_retire_stage (void)
{
  Fixture f;
  fixture_init (&f, "transition-lens-retire-XXXXXX");
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.directory,
      provisioning_uuid, &f.evidence, f.recorded), ==, WYRELOG_E_OK);
  Identity stage = stage_create (&f);
  Identity live = live_stage (&f);
  g_assert_cmpuint (stage.domain, ==, f.recorded);
  g_assert_cmpuint (stage.object, ==, live.object);
  Identity main = recorded (&f, &f.live_main);

  WylFactArtifactTransitionPosix *provider = provider_open (&f);
  Observation before = { 0 };
  g_assert_cmpint (authorize_retire (provider, &main, &stage, &before), ==,
      WYRELOG_E_OK);
  /* The model wants every entry on the directory's device, so the
   * directory and the lock are recorded too. */
  g_assert_cmpuint (before.directory_identity.domain, ==, f.recorded);
  g_assert_cmpuint (before.lease_identity.domain, ==, f.recorded);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&before.entries[MT (SLOT_MAIN)].identity, &main));
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&before.entries[MT (SLOT_STAGE)].identity, &stage));

  /* The restore inventory reports the same R identities, which the
   * validation stage observation compares against the journal. */
  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.directory, provisioning_uuid, &f.evidence, &pair), ==,
      WYRELOG_E_OK);
  WylFactGraphRestoreInventory inventory = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.directory, f.lease, pair, operation_uuid, &stage, &main,
      &inventory), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&inventory.stage_identity,
      &before.entries[MT (SLOT_STAGE)].identity));
  wyl_fact_graph_provisioned_pair_free (pair);

  /* Execute mints the stage the way capture did, so RETIRE_STAGE applies. */
  WylFactArtifactMainTransitionEffect effect = MT (EFFECT_UNKNOWN);
  WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
  g_assert_cmpint (wyl_fact_artifact_transition_posix_execute (provider,
      &before, MT (OP_RETIRE_STAGE), &effect, &durability), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (effect, ==, MT (EFFECT_APPLIED));
  struct stat status;
  g_assert_cmpint (fstatat (f.directory.graph_fd, f.names.stage, &status,
      AT_SYMLINK_NOFOLLOW), !=, 0);
  wyl_fact_artifact_transition_posix_free (provider);
  fixture_clear (&f);
}

/* An execute-side mint that bypasses the lens differs from the capture
 * only in its domain.  That is UNKNOWN, which every caller maps to BUSY
 * with no journal write, never NOT_APPLIED (R-N4). */
static void
test_entry_lens_bypass_unknown (void)
{
  Fixture f;
  fixture_init (&f, "transition-lens-bypass-XXXXXX");
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.directory,
      provisioning_uuid, &f.evidence, f.recorded), ==, WYRELOG_E_OK);
  Identity stage = stage_create (&f);
  Identity main = recorded (&f, &f.live_main);
  WylFactArtifactTransitionPosix *provider = provider_open (&f);
  Observation before = { 0 };
  g_assert_cmpint (authorize_retire (provider, &main, &stage, &before), ==,
      WYRELOG_E_OK);
  wyl_fact_artifact_transition_posix_set_entry_lens_bypass_for_test (TRUE);
  WylFactArtifactMainTransitionEffect effect = MT (EFFECT_APPLIED);
  WylFactArtifactMainTransitionDurabilityEvidence durability = { 0 };
  g_assert_cmpint (wyl_fact_artifact_transition_posix_execute (provider,
      &before, MT (OP_RETIRE_STAGE), &effect, &durability), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (effect, ==, MT (EFFECT_UNKNOWN));
  wyl_fact_artifact_transition_posix_set_entry_lens_bypass_for_test (FALSE);
  struct stat status;
  g_assert_cmpint (fstatat (f.directory.graph_fd, f.names.stage, &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  /* Without the bypass the same authorization applies. */
  g_assert_cmpint (wyl_fact_artifact_transition_posix_execute (provider,
      &before, MT (OP_RETIRE_STAGE), &effect, &durability), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (effect, ==, MT (EFFECT_APPLIED));
  wyl_fact_artifact_transition_posix_free (provider);
  fixture_clear (&f);
}

/* The old-pair witness is matched in live space, so the scanner refuses it
 * together with an active lens. */
static void
test_old_pair_refused_under_lens (void)
{
  Fixture f;
  fixture_init (&f, "transition-lens-old-pair-XXXXXX");
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.directory,
      provisioning_uuid, &f.evidence, f.recorded), ==, WYRELOG_E_OK);
  gint guard_fd = openat (f.directory.graph_fd,
          WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME,
          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (guard_fd, >=, 0);
  const WylFactArtifactInventoryPosixOldPair old_pair = {
    .slot = MT (SLOT_MAIN),
    .identity = f.live_main,
  };
  WylFactArtifactMainTransitionEntryEvidence entries[MT (SLOT_COUNT)];
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  g_assert_cmpint
    (wyl_fact_artifact_inventory_posix_capture_with_old_pair_lens
        (f.directory.graph_fd, geteuid (), guard_fd, f.names.stage,
      f.names.rollback, &old_pair, &f.directory.darwin_lens, NULL, NULL,
      NULL, &snapshot, entries), ==, WYRELOG_E_INVALID);
  g_assert_null (snapshot);
  g_assert_cmpint
    (wyl_fact_artifact_inventory_posix_capture_with_old_pair_lens
        (f.directory.graph_fd, geteuid (), guard_fd, f.names.stage,
      f.names.rollback, NULL, &f.directory.darwin_lens, NULL, NULL, NULL,
      &snapshot, entries), ==, WYRELOG_E_OK);
  const Identity main = recorded (&f, &f.live_main);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&entries[MT (SLOT_MAIN)].identity, &main));
  close (guard_fd);
  fixture_clear (&f);
}

/* The capture and admit of an unanchored graph whose stage stat reports a
 * foreign owner.  An unprivileged test cannot chown, so the owner comes from
 * darwin-foreign-owner's interposed stat; it is not attempted on Linux.
 * fact-artifact-transition-posix keeps the mode cases: its closure is pinned
 * by test-fact-artifact-transition-driver-wiring.py. */
static wyrelog_error_t
admit_stage (WylFactArtifactTransitionPosix *provider, const Identity *main,
    const Identity *stage, Observation *out_before,
    WylFactArtifactMainTransitionResult *out_result)
{
  WylFactArtifactTransitionPosixLifecycle lifecycle = { .sealed = TRUE };
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  wyrelog_error_t rc = wyl_fact_artifact_transition_posix_capture (provider,
          &lifecycle, &snapshot, out_before);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactArtifactMainTransitionRequest request = {
    .operation_uuid = operation_uuid,
    .directory_identity = out_before->directory_identity,
    .lease_identity = out_before->lease_identity,
    .expected_main_identity = *main,
    .staged_main_identity = *stage,
    .resume_forbidden = TRUE,
  };
  g_autoptr (WylFactArtifactMainTransition) transition = NULL;
  rc = wyl_fact_artifact_main_transition_admit (&request, snapshot,
          out_before, out_result, &transition);
  g_assert_true (rc == WYRELOG_E_OK ? transition != NULL : transition == NULL);
  return rc;
}

static void
test_ownership_foreign_owner (void)
{
  Fixture f;
  fixture_init (&f, "transition-lens-foreign-owner-XXXXXX");
  (void) stage_create (&f);
  const Identity stage = live_stage (&f);
  WylFactArtifactTransitionPosix *provider = provider_open (&f);
  Observation before = { 0 };
  WylFactArtifactMainTransitionResult result = { 0 };

  wyl_test_foreign_owner_arm (stage.domain, stage.object);
  g_assert_cmpint (admit_stage (provider, &f.live_main, &stage, &before,
      &result), ==, WYRELOG_E_POLICY);
  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint (before.entries[MT (SLOT_STAGE)].owner_state, ==,
      MT (OWNER_WRONG_PRINCIPAL));
  g_assert_cmpint (result.refusal, ==, MT (REFUSAL_OWNERSHIP));

  result = (WylFactArtifactMainTransitionResult) { 0 };
  g_assert_cmpint (admit_stage (provider, &f.live_main, &stage, &before,
      &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (before.entries[MT (SLOT_STAGE)].owner_state, ==,
      MT (OWNER_CONFORMING));
  wyl_fact_artifact_transition_posix_free (provider);
  fixture_clear (&f);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact/artifact-transition-posix-lens/unanchored-refused",
      test_unanchored_refused);
  g_test_add_func ("/fact/artifact-transition-posix-lens/retire-stage",
      test_anchored_retire_stage);
  g_test_add_func ("/fact/artifact-transition-posix-lens/bypass-unknown",
      test_entry_lens_bypass_unknown);
  g_test_add_func ("/fact/artifact-transition-posix-lens/old-pair-refused",
      test_old_pair_refused_under_lens);
  g_test_add_func
    ("/fact/artifact-transition-posix-lens/ownership-foreign-owner",
      test_ownership_foreign_owner);
  return wyl_test_normalize_exit_status (g_test_run ());
}
