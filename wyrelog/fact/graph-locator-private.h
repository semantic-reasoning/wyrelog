/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

#include "graph-artifact-inventory-private.h"
#include "graph-locator-darwin-private.h"
#include "wyrelog/error.h"

G_BEGIN_DECLS;

#define WYL_FACT_GRAPH_PATH_VERSION 1u

typedef struct
{
  guint version;
  gchar *tenant_component;
  gchar *graph_component;
} WylFactGraphLocator;

#ifdef G_OS_WIN32
typedef struct
{
  guint64 volume_serial;
  guint8 file_id[16];
} WylFactGraphWinIdentity;

/* Private, versioned locator evidence for a Windows provisioning operation.
 * UUIDv7 selects the operation-derived stage component, but it is not file
 * provenance: callers persist this tuple before they may later reopen a
 * stage or adopt `facts.duckdb`.  It intentionally exposes neither a path
 * nor a HANDLE. */
#define WYL_FACT_GRAPH_WIN_OPERATION_EVIDENCE_VERSION 1u
typedef struct
{
  guint version;
  /* Canonical UUIDv7 bytes bind this evidence to one operation, rather than
   * merely to whichever fixed final currently has the recorded FileId. */
  guint8 operation_uuid[16];
  WylFactGraphWinIdentity graph_identity;
  WylFactGraphWinIdentity artifact_identity;
} WylFactGraphWinOperationEvidence;
#endif

typedef struct
{
#ifdef G_OS_WIN32
  gpointer handle;
  WylFactGraphWinIdentity identity;
#else
  gint fd;
  guint64 device;
  guint64 inode;
#endif
  gchar *path;
  wyrelog_error_t (*checkpoint) (const gchar * point, gpointer user_data);
  gpointer checkpoint_data;
} WylFactGraphResolver;

typedef struct
{
#ifdef G_OS_WIN32
  gpointer handle;
  WylFactGraphWinIdentity identity;
#else
  gint fd;
  guint64 device;
  guint64 inode;
#endif
  guint64 size_bytes;
} WylFactGraphRegularFile;

typedef struct
{
#ifdef G_OS_WIN32
  gpointer root_handle;
  gpointer tenant_handle;
  gpointer graph_handle;
  WylFactGraphWinIdentity root_identity;
  WylFactGraphWinIdentity tenant_identity;
  WylFactGraphWinIdentity graph_identity;
#else
  gint root_fd;
  gint tenant_fd;
  gint graph_fd;
  guint64 root_device;
  guint64 root_inode;
  guint64 tenant_device;
  guint64 tenant_inode;
  guint64 graph_device;
  guint64 graph_inode;
#ifdef __APPLE__
  /* #1303: set only by wyl_fact_graph_directory_darwin_anchor.  The lens
   * maps the journal's recorded device to graph_device; the anchored device
   * is the recorded device it was proved for, 0 while unanchored. */
  WylFactGraphDarwinDeviceLens darwin_lens;
  guint64 darwin_anchored_device;
#endif
#endif
  gchar *root_path;
  gchar *tenant_component;
  gchar *graph_component;
  wyrelog_error_t (*checkpoint) (const gchar * point, gpointer user_data);
  gpointer checkpoint_data;
} WylFactGraphDirectory;

/* Opaque authority for one exact retained provisioning pair.  It owns
 * independent root/tenant/graph and final-file handles and pins the identity
 * verified by the #595 exact opener; callers cannot retarget it by changing
 * either retained name.
 *
 * There is no Windows analogue of the POSIX retained nlink==2 pair.  Windows
 * publishes by rename, so after publish the stage name does not exist and the
 * final is at NumberOfLinks == 1 by construction; its substitute is the
 * WylFactGraphWinOperationEvidence tuple minted from the stage before the
 * rename, whose artifact identity survives it.  That tuple must be supplied by
 * the caller and cannot be read back from the filesystem; its durable home is
 * the ACTIVE provisioning record (#816), from which a caller reconstitutes a
 * pair after a restart. */
typedef struct WylFactGraphProvisionedPair WylFactGraphProvisionedPair;

typedef struct _WylFactRootWriterLease WylFactRootWriterLease;

typedef struct
{
  WylFactArtifactInventoryObservation observation;
  WylFactArtifactInventoryIdentity stage_identity;
  guint64 stage_bytes;
  WylFactArtifactInventoryIdentity main_identity;
  gboolean main_present;
} WylFactGraphRestoreInventory;

/* Read-only destination observation before any restore stage exists. The
 * caller supplies the exact ACTIVE pair authority, or NULL for an empty
 * graph. A stage, rollback, WAL sidecar, or foreign entry fails closed; the
 * existing facts.duckdb.lock file is allowed. */
typedef struct
{
  WylFactArtifactInventoryObservation observation;
  WylFactArtifactInventoryIdentity main_identity;
  gboolean main_present;
} WylFactGraphPreStageInventory;

wyrelog_error_t wyl_fact_graph_directory_pre_stage_inventory
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const WylFactArtifactInventoryIdentity *expected_main,
    WylFactGraphPreStageInventory *out_inventory);

/* Observational restore preflight under the session-owned root writer lease.
 * The guard identity is the verified root directory (the actual flock
 * object), NOT the generic artifact namespace guard. The caller supplies
 * the unique ACTIVE pair authority; this provider neither discovers nor
 * creates it. Zero expected_main requires NULL pair; otherwise pair is
 * mandatory. No locks or namespaces are created. Output is zero on failure.
 * This bounded observation does not exclude non-cooperating writers. */
wyrelog_error_t wyl_fact_graph_directory_restore_inventory
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const gchar *operation_uuid,
    const WylFactArtifactInventoryIdentity *expected_stage,
    const WylFactArtifactInventoryIdentity *expected_main,
    WylFactGraphRestoreInventory *out_inventory);

typedef struct
{
  gint fd;
  gchar *stage_basename;
  gchar *final_basename;
  /* Exact provisioning stages are derived from a durable UUIDv7 operation
   * record.  Their publication path never trusts a source pathname after the
   * handle has been acquired. */
  gboolean exact_provisioning_stage;
  /* Restore stages are preflight-only and cannot use generic publication or
   * abort transitions. */
  gboolean offline_restore_stage;
#ifdef G_OS_WIN32
  WylFactGraphWinIdentity identity;
  WylFactGraphWinIdentity graph_identity;
  WylFactGraphWinOperationEvidence operation_evidence;
#else
  guint64 device;
  guint64 inode;
  guint64 graph_device;
  guint64 graph_inode;
#endif
} WylFactGraphStage;

#ifdef G_OS_WIN32
#define WYL_FACT_GRAPH_RESOLVER_INIT { .handle = NULL }
#define WYL_FACT_GRAPH_DIRECTORY_INIT \
  { .root_handle = NULL, .tenant_handle = NULL, .graph_handle = NULL }
#define WYL_FACT_GRAPH_REGULAR_FILE_INIT { .handle = NULL }
#else
#define WYL_FACT_GRAPH_RESOLVER_INIT { .fd = -1 }
#define WYL_FACT_GRAPH_DIRECTORY_INIT \
  { .root_fd = -1, .tenant_fd = -1, .graph_fd = -1 }
#define WYL_FACT_GRAPH_REGULAR_FILE_INIT { .fd = -1 }
#endif
#define WYL_FACT_GRAPH_STAGE_INIT { .fd = -1 }

/* Opaque, read-only access to one journal-identified offline-restore stage.
 * It cannot publish, rename, unlink, or open the canonical main artifact. */
typedef struct WylFactGraphRestoreStageReader WylFactGraphRestoreStageReader;

wyrelog_error_t wyl_fact_graph_directory_restore_stage_reader_open_exact
  (WylFactGraphDirectory *directory, const gchar *operation_uuid,
    const WylFactArtifactInventoryIdentity *expected_identity,
    WylFactGraphRestoreStageReader **out_reader);
wyrelog_error_t wyl_fact_graph_restore_stage_reader_revalidate
  (WylFactGraphRestoreStageReader *reader);
wyrelog_error_t wyl_fact_graph_restore_stage_reader_get_size
  (WylFactGraphRestoreStageReader *reader, guint64 *out_size);
wyrelog_error_t wyl_fact_graph_restore_stage_reader_read_at
  (WylFactGraphRestoreStageReader *reader, guint64 offset, guint8 *buffer,
    gsize length, gsize *out_bytes_read);
void wyl_fact_graph_restore_stage_reader_free
  (WylFactGraphRestoreStageReader *reader);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylFactGraphRestoreStageReader,
    wyl_fact_graph_restore_stage_reader_free)

wyrelog_error_t wyl_fact_graph_component_encode (const gchar * value,
    gchar ** out_component);
wyrelog_error_t wyl_fact_graph_component_decode (const gchar * component,
    gchar ** out_value);
gboolean wyl_fact_graph_owner_mode_is_secure_for_test (guint32 mode,
    guint64 owner, guint64 expected_owner, guint32 expected_mode);
wyrelog_error_t wyl_fact_graph_locator_init (WylFactGraphLocator * locator,
    const gchar * tenant_id, const gchar * graph_id);
void wyl_fact_graph_locator_clear (WylFactGraphLocator * locator);
/* Two distinct domains.  `relative_dir` composes the canonical relative-path
 * domain, which is forward-slash on every platform: it is what the journal
 * and the store's CHECK constraints accept, and what
 * `wyl_fact_graph_relative_path_is_valid` validates.  `descriptive_path`
 * composes a native filesystem path under |fact_root| and therefore uses the
 * platform separator.  Neither is a substitute for the other. */
gchar *wyl_fact_graph_locator_relative_dir (const WylFactGraphLocator *
    locator);
gchar *wyl_fact_graph_locator_descriptive_path (const gchar * fact_root,
    const WylFactGraphLocator * locator);
gboolean wyl_fact_graph_relative_path_is_valid (const gchar * value);
wyrelog_error_t wyl_fact_graph_resolver_open (const gchar * fact_root,
    WylFactGraphResolver * out_resolver);
wyrelog_error_t wyl_fact_graph_resolver_revalidate (WylFactGraphResolver *
    resolver);
void wyl_fact_graph_resolver_clear (WylFactGraphResolver * resolver);
void wyl_fact_graph_resolver_set_checkpoint_for_test
  (WylFactGraphResolver * resolver,
    wyrelog_error_t (*checkpoint) (const gchar * point, gpointer user_data),
    gpointer user_data);
wyrelog_error_t wyl_fact_graph_resolver_open_directory
  (WylFactGraphResolver * resolver, const WylFactGraphLocator * locator,
    gboolean create, WylFactGraphDirectory * out_directory);
wyrelog_error_t wyl_fact_graph_resolver_open_relative_regular
  (WylFactGraphResolver * resolver, const gchar * relative_path,
    WylFactGraphRegularFile * out_file);
#ifdef G_OS_WIN32
/* Open one exact, single-component child of the resolver's root as a regular
 * file, with the proofs the relative form applies to a path's last component:
 * reparse denial, regular-ness, a single link, the protected owner-only DACL
 * and exactly one spelling of the name resolving to the held object.  The
 * relative form requires a separator, so a flat directory such as an offline
 * backup bundle has no other way to reach its entries.  Windows only: the
 * POSIX readers open their children with openat. */
wyrelog_error_t wyl_fact_graph_resolver_open_child_regular
  (WylFactGraphResolver * resolver, const gchar * basename,
    WylFactGraphRegularFile * out_file);
#endif
void wyl_fact_graph_regular_file_clear (WylFactGraphRegularFile * file);
void wyl_fact_graph_directory_clear (WylFactGraphDirectory * directory);
gchar *wyl_fact_graph_directory_descriptive_path (const WylFactGraphDirectory
    * directory);
gchar *wyl_fact_graph_directory_descriptive_file (const WylFactGraphDirectory
    * directory, const gchar * basename);
wyrelog_error_t wyl_fact_graph_directory_open_file
  (WylFactGraphDirectory * directory, const gchar * basename,
    gboolean writable, gint * out_fd);
wyrelog_error_t wyl_fact_graph_directory_secure_file_mode
  (WylFactGraphDirectory * directory, const gchar * basename);
#ifdef __APPLE__
/* #1303: proves the held graph directory is the one EVIDENCE names (decoded
 * against OPERATION_UUID) and binds RECORDED_DEVICE, the journal's device
 * for this graph, to its live device.  A rebase activates the directory's
 * lens; read-only and snapshot mounts refuse.  RECORDED_DEVICE 0 means the
 * journal recorded no identity for this graph: nothing is anchored and
 * OPERATION_UUID and EVIDENCE may be NULL, and that holds on an already
 * anchored directory too, which keeps its lens.  Anchoring again with the
 * same device is OK; another device is POLICY.  Call after the directory
 * open and before any pair, witness, provider or reader open, whose clones
 * copy the lens; a restore inventory refuses a pair whose lens differs. */
wyrelog_error_t wyl_fact_graph_directory_darwin_anchor
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    const WylFactGraphDarwinOperationEvidence * evidence,
    guint64 recorded_device);
/* Create the absent canonical final directly through the held graph directory,
 * then sync and capture ADR 0006 evidence from the still-held descriptors.
 * After O_EXCL succeeds, failure cleanup is close-only and intentionally
 * leaves the final-created/evidence-absent recovery wedge. */
wyrelog_error_t wyl_fact_graph_directory_create_darwin_provisioned_final
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphDarwinOperationEvidence * out_evidence,
    WylFactGraphRegularFile * out_final);
#endif
wyrelog_error_t wyl_fact_graph_directory_stage_create
  (WylFactGraphDirectory * directory, const gchar * final_basename,
    WylFactGraphStage * out_stage);
/* Create exactly one durable provisioning stage.  |operation_uuid| must be a
 * canonical UUIDv7; the locator derives `provision-<uuidv7>.sqlite` and the
 * fixed `facts.duckdb` final name internally.  This API never generates
 * identifiers and never reuses an existing entry.  EEXIST is BUSY. */
wyrelog_error_t wyl_fact_graph_directory_stage_create_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphStage * out_stage);
/* Create a private, operation-named offline-restore stage. The basename is
 * derived internally as restore-<canonical UUIDv7>.duckdb. This is separate
 * from the provisioning-stage namespace and does not authorize publication.
 * An existing entry is a collision and is never replaced. POSIX creation,
 * open, and revalidation refuse the stage's operation-derived WAL,
 * WAL-checkpoint, and WAL-recovery sidecars when observed; checks are
 * point-in-time and do not lock out external writers. */
wyrelog_error_t wyl_fact_graph_directory_restore_stage_create_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphStage * out_stage);
wyrelog_error_t wyl_fact_graph_directory_restore_stage_revalidate
  (WylFactGraphDirectory * directory, WylFactGraphStage * stage);
wyrelog_error_t wyl_fact_graph_directory_restore_stage_get_size
  (WylFactGraphDirectory * directory, WylFactGraphStage * stage,
    guint64 * out_size);
wyrelog_error_t wyl_fact_graph_directory_restore_stage_sync
  (WylFactGraphDirectory * directory, WylFactGraphStage * stage);
/* Reopen only the exact persisted provisioning-stage name.  This never
 * creates a file; absence is NOT_FOUND.  A returned handle proves current
 * resolver-relative binding, not pre-crash provenance. */
wyrelog_error_t wyl_fact_graph_directory_stage_open_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphStage * out_stage);
#ifdef G_OS_WIN32
/* Return the versioned evidence minted by exact stage creation/reopen.  This
 * is private locator metadata; #544 owns its durable record and ordering. */
wyrelog_error_t wyl_fact_graph_stage_get_windows_operation_evidence
  (const WylFactGraphStage * stage,
    WylFactGraphWinOperationEvidence * out_evidence);
/* Exact equality of two operation-evidence tuples, each of which must also be
 * well formed (current version, a UUIDv7 operation id, non-zero graph and
 * artifact identities).  A caller that re-reads an ACTIVE record under proof
 * compares the tuple it loaded earlier with this. */
gboolean wyl_fact_graph_windows_operation_evidence_equal
  (const WylFactGraphWinOperationEvidence * left,
    const WylFactGraphWinOperationEvidence * right);
/* Reopen only the canonical UUIDv7-derived stage after exact equality with
 * durable operation evidence.  UUID-only stage reopen remains fail-closed on
 * Windows because a name does not establish provenance. */
wyrelog_error_t wyl_fact_graph_directory_stage_open_exact_with_evidence
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    const WylFactGraphWinOperationEvidence * expected_evidence,
    WylFactGraphStage * out_stage);
/* Open the fixed native final only after exact evidence equality.  This is
 * the Windows replacement for the POSIX retained hard-link-pair API. */
wyrelog_error_t wyl_fact_graph_directory_open_provisioned_final_with_evidence
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    const WylFactGraphWinOperationEvidence * expected_evidence,
    WylFactGraphRegularFile * out_final);
/* Publish the evidence-bound exact stage with a no-replace native rename.
* The expected tuple must be the same tuple returned at stage creation. */
wyrelog_error_t wyl_fact_graph_stage_publish_with_evidence
  (WylFactGraphDirectory * directory, WylFactGraphStage * stage,
    const WylFactGraphWinOperationEvidence * expected_evidence);
/* Adopt the published final as a provisioned pair after exact evidence
 * equality.  The evidence must be the tuple minted before the publishing
 * rename: wyl_fact_graph_stage_publish_with_evidence forgets it, so a caller
 * that reads it afterwards gets WYRELOG_E_INVALID.  The pair clones the
 * directory, so it outlives the caller's own WylFactGraphDirectory. */
wyrelog_error_t wyl_fact_graph_directory_open_provisioned_pair_exact_with_evidence
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    const WylFactGraphWinOperationEvidence * expected_evidence,
    WylFactGraphProvisionedPair ** out_pair);
/* Hot-path re-proof.  This is NOT the full contract, and the difference is
 * deliberate.  Only the locator and the artifact-namespace implementation may
 * call it: every other caller wants wyl_fact_graph_provisioned_pair_revalidate.
 * It is declared here rather than in fact/graph-provisioned-pair-internal.h so
 * the locator's own tests can pin the difference between the two forms.
 *
 * Both forms re-prove the artifact identity, NumberOfLinks == 1, its binding
 * to the fixed `facts.duckdb` name, its protected owner-only DACL under the
 * SID pinned at construction and still held by the live process token, and the
 * graph directory's identity and its name binding inside its tenant.
 *
 * The full form additionally re-walks the absolute path from the volume root
 * to the fact root.  On POSIX that walk is fstat-cheap and runs on every
 * lease; the Windows twin enumerates the volume root and every intermediate
 * component with FILE_ID_EXTD_DIRECTORY_INFO, so it runs only at pair
 * construction and at each open_identified_provisioned_pair_pinned boundary.
 *
 * Residual: a substitution of the fact root or the tenant directory ABOVE the
 * graph directory is caught at those two boundaries, not between them within a
 * live namespace.  The form reachable under a live pair needs no rename --
 * unprotecting an ancestor's DACL is the one tests/test-fact-graph-locator-
 * windows.c pins, in both directions.  Renaming an ancestor, or planting a
 * second entry alias-equivalent to a path component (validate_parent_entry
 * accepts exactly one exact-spelled entry whose FileId matches, and no other
 * alias-equivalent), is beyond that suite: Win32 canonicalisation cannot
 * produce a coexisting trailing-dot or case variant, though an attacker using
 * the \\?\ prefix or a case-sensitive directory can.  The pair holds all three
 * directory handles open and re-proves the graph handle, so such a
 * substitution leaves the live namespace serving the original object while
 * fresh resolvers reach the new one: it fails stale, not open.
 *
 * A live pair also happens to leave those directories un-renameable in
 * practice, but that is an observation about one attack vector on one
 * filesystem, not a contract: the locator requires only DRIVE_FIXED and
 * non-remote.  No check may be removed on the strength of it. */
wyrelog_error_t wyl_fact_graph_provisioned_pair_revalidate_bound
  (WylFactGraphProvisionedPair * pair);
#endif
#ifdef __APPLE__
/* Reconstitute a Darwin provisioned authority only from durable ADR 0006
 * evidence.  The canonical final is reopened through the held graph chain;
 * the operation-derived legacy stage must remain absent. */
wyrelog_error_t
wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    const WylFactGraphDarwinOperationEvidence * expected_evidence,
    WylFactGraphProvisionedPair ** out_pair);
#endif
/* Open the intentionally retained `stage + facts.duckdb` provisioning pair.
 * The operation UUID is canonical UUIDv7 and derives both names internally.
 * This is read-only and accepts only a secure nlink=2 pair whose two names
 * identify the same file; callers must still validate the held DB identity. */
wyrelog_error_t wyl_fact_graph_directory_open_provisioned_final_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphRegularFile * out_final);
/* The name-only form.  Windows has no name-only adoption path and fails this
 * closed: an operation UUID derives a name, and a name is not provenance
 * there.  Its callable form is
 * wyl_fact_graph_directory_open_provisioned_pair_exact_with_evidence below.
 * Callers load the operation-evidence tuple from its durable home, the ACTIVE
 * provisioning record (#816), and call that form; the locator has no
 * policy-store access, so this never becomes a wrapper around it. */
wyrelog_error_t wyl_fact_graph_directory_open_provisioned_pair_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphProvisionedPair ** out_pair);
WylFactGraphProvisionedPair *wyl_fact_graph_provisioned_pair_ref
  (WylFactGraphProvisionedPair * pair);
void wyl_fact_graph_provisioned_pair_free (WylFactGraphProvisionedPair * pair);
wyrelog_error_t wyl_fact_graph_provisioned_pair_revalidate
  (WylFactGraphProvisionedPair * pair);
/* Revalidate the exact active pair and prove it belongs to this held graph
 * directory. On POSIX the main and provisioning companion are the only two
 * links to the held inode; on Windows the FileIds the two directory handles
 * hold decide. This does not permit a post-RETAIN pair. */
wyrelog_error_t wyl_fact_graph_provisioned_pair_revalidate_in_directory
  (WylFactGraphProvisionedPair *pair,
    const WylFactGraphDirectory *directory);
/* Copy the held ACTIVE main identity after a fresh exact pair revalidation. */
wyrelog_error_t wyl_fact_graph_provisioned_pair_main_identity
  (WylFactGraphProvisionedPair *pair,
    WylFactArtifactInventoryIdentity *out_identity);

typedef struct WylFactGraphProvisionedRestoreWitness
    WylFactGraphProvisionedRestoreWitness;
typedef enum
{
  WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,
  WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
  WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION,
} WylFactGraphProvisionedRestoreSlot;

/* Ephemeral read-only proof of the old provisioned inode across restore
 * renames. The caller must freshly verify that provisioning_uuid is ACTIVE
 * for the same sealed tenant/graph/store and policy generations; this locator
 * cannot authenticate policy. It derives both names from canonical UUIDs and
 * never supplies an fd, name or transferable authorization to its caller.
 * READY requires main+companion; RETAINED requires rollback+companion and
 * allows a distinct one-link new main. DUAL_COMPANION adds the replacement
 * companion bound to a distinct two-link new main. Reconstruct after restart and
 * revalidate immediately before each use. Darwin and Windows fail closed. */
wyrelog_error_t wyl_fact_graph_provisioned_restore_witness_open
  (WylFactGraphDirectory *directory, const gchar *provisioning_uuid,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness);
wyrelog_error_t wyl_fact_graph_provisioned_restore_witness_revalidate
  (WylFactGraphProvisionedRestoreWitness *witness,
    const WylFactGraphDirectory *directory);
void wyl_fact_graph_provisioned_restore_witness_free
  (WylFactGraphProvisionedRestoreWitness *witness);
#ifdef __APPLE__
/* The Darwin restore witness.  A provisioned macOS main has one link, so
 * the proof is the ADR 0006 evidence recorded at provisioning, compared on a
 * held descriptor together with the journal-pinned dev/ino, mode 0600, the
 * caller's uid and the absence of provisioning names (`provision-*.sqlite`).
 * READY_MAIN witnesses `facts.duckdb`.  RETAINED_ROLLBACK witnesses the old
 * main at this restore's operation-derived rollback name, never at a name
 * found by its ID, and requires `facts.duckdb` to be absent or a different
 * one-link 0600 file the caller owns (ADR 0006, "Restore witness").
 * DUAL_COMPANION is INVALID. The name-only opener's caller obligations
 * also apply. */
wyrelog_error_t wyl_fact_graph_provisioned_restore_witness_open_with_evidence
  (WylFactGraphDirectory *directory, const gchar *provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *expected_evidence,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness);
/* Darwin restore replacement evidence (ADR 0006, "Restore replacement
 * evidence").  After SYNC_PUBLISH_DIR the caller passes the authenticated
 * journal pins of the published restore stage: device and inode, logical
 * size, "sha256:" checksum, and the replacement provisioning UUID that the
 * evidence binds.  Both forms reopen `facts.duckdb` through the held graph
 * chain and require, before and after a full checksum re-read through that
 * descriptor, those pins, one link, mode 0600, the effective owner and
 * `provision-<replacement>.sqlite` absent.  The device number is compared,
 * never relaxed; on macOS the journal's device is first mapped to the live
 * one through the device lens of the anchored graph directory (#1303).  The
 * caller holds the root writer lease and quiescence; the before/after stat
 * comparison detects a writer but does not replace them.
 * Capture applies only while the `reserved` replacement row has no evidence;
 * compare applies once it has, and never recaptures.  Any mismatch is an
 * operator wedge.  No descriptor escapes; out_evidence stays zero on
 * failure. */
wyrelog_error_t
wyl_fact_graph_directory_capture_darwin_replacement_evidence
  (WylFactGraphDirectory *directory, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *staged_main,
    guint64 logical_bytes, const gchar *checksum,
    WylFactGraphDarwinOperationEvidence *out_evidence);
wyrelog_error_t
wyl_fact_graph_directory_compare_darwin_replacement_evidence
  (WylFactGraphDirectory *directory, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *staged_main,
    guint64 logical_bytes, const gchar *checksum,
    const WylFactGraphDarwinOperationEvidence *expected_evidence);
/* Darwin post-publication namespace proof under the retained root writer
 * lease (ADR 0006, "Restore replacement evidence").  The held graph directory,
 * mode 0700, holds exactly `facts.duckdb`, this restore's rollback name and
 * at most `facts.duckdb.lock`, each a one-link 0600 regular file of the
 * effective owner.  `facts.duckdb` is expected_new_main by device and inode
 * with logical_bytes as its size; the rollback name is expected_old_main,
 * proved by the old ACTIVE record's evidence through the RETAINED_ROLLBACK
 * witness.  The restore stage, both provisioning legacy names and every
 * other name are refused.  This proves neither the new main's bytes nor its
 * evidence: the caller runs the replacement capture or compare for that.
 * Read-only; no witness or descriptor escapes.  After SYNC_PUBLISH_DIR
 * NOT_FOUND, BUSY and INVALID are refusals for that journal; IO and NOMEM
 * pass through. */
wyrelog_error_t wyl_fact_graph_restore_darwin_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes);
/* The same namespace proof before any replacement is reserved, for a tenant
 * restore at PUBLISHED or PUBLISHED_DURABLE (ADR 0006, "Restore replacement
 * evidence").  `facts.duckdb` is expected_new_main by device and inode with
 * logical_bytes as its size; the rollback name is expected_old_main, proved
 * by the old ACTIVE record's evidence through the RETAINED_ROLLBACK witness;
 * at most `facts.duckdb.lock` besides them, and nothing else. The witness
 * refuses every `provision-*.sqlite` entry. The closed inventory also
 * excludes those entries and the restore stage. No witness or descriptor
 * escapes this read-only proof.
 * POLICY, NOT_FOUND, BUSY and INVALID are refusals for the caller to map;
 * IO and NOMEM pass through. */
wyrelog_error_t
wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes);
#endif
/* Post-publication read-only proof. The old ACTIVE companion and rollback
 * still bind the old inode; the replacement companion and new main bind a
 * distinct inode. Callers must authenticate both UUIDs against one durable
 * restore reservation and retain the sealed/root writer authority. This
 * does not prove journal decision, directory closure or durability by itself.
 * Darwin fails closed for good: it proves the same state with
 * wyl_fact_graph_restore_darwin_post_publish_shape_open and the replacement
 * evidence capture and compare.  Windows fails closed. */
wyrelog_error_t wyl_fact_graph_provisioned_restore_dual_witness_open
  (WylFactGraphDirectory *directory, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphProvisionedRestoreWitness **out_witness);
typedef enum
{
  WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID,
  WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK,
  WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION,
} WylFactGraphRestorePostPublishLayout;
/* Read-only exact namespace proof under the retained root writer lease.
 * The caller selects the required layout from durable policy/journal state;
 * this function never infers phase, durability or policy authority. The
 * observation is ephemeral. Before a later effect, reopen the exact shape
 * under the lease and quiescence; witness-only revalidation does not prove
 * that the bounded namespace has remained closed. */
wyrelog_error_t wyl_fact_graph_restore_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness);
/* Exact tenant v5 post-PUBLISH shape with no replacement companion. The
 * old rollback/companion pair and new one-link main are held and rechecked
 * under the lease; the stage and every unlisted sidecar must be absent. */
wyrelog_error_t wyl_fact_graph_restore_tenant_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main);
/* The tenant post-publish proof bound to a proposed replacement name. */
wyrelog_error_t wyl_fact_graph_restore_tenant_reserved_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main);
typedef enum
{
  WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID,
  WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL,
  WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL,
  WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL,
} WylFactGraphRestoreSelectedCleanupShape;
/* The only accepted partial state has the old rollback at nlink=1 after its
 * companion was unlinked. The new main and companion stay an exact nlink=2
 * pair in every accepted state. This is a transient read-only observation. */
wyrelog_error_t wyl_fact_graph_restore_selected_cleanup_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestoreSelectedCleanupShape *out_shape);
/* Caller must hold durable selected/pending FINALIZE policy authority, the
 * root writer lease and graph runtime quiescence. Each unlink is preceded by
 * exact inventory proof. A failure may leave PARTIAL or TERMINAL; retry from
 * fresh journal and shape observations. Success includes directory fsync and
 * a final exact TERMINAL proof. */
wyrelog_error_t wyl_fact_graph_restore_selected_cleanup_execute
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main);
#ifdef __APPLE__
/* Darwin selected cleanup (ADR 0006, "Restore replacement evidence").  No
 * companion, so never PARTIAL.  DUAL is the post-publication namespace that
 * wyl_fact_graph_restore_darwin_post_publish_shape_open proves, with
 * old_evidence the old main's evidence rebuilt from the restore_selected
 * record.  TERMINAL is that namespace without the rollback name:
 * `facts.duckdb` is expected_new_main by device and inode, one link, 0600,
 * owned, of logical_bytes, at most `facts.duckdb.lock` beside it, which must
 * not be expected_old_main, and nothing else.  TERMINAL proves neither the
 * new main's bytes nor its evidence, so the caller's replacement compare is
 * mandatory on both shapes.  Read-only; no witness or descriptor escapes;
 * out_shape is INVALID on failure. */
wyrelog_error_t wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes, WylFactGraphRestoreSelectedCleanupShape *out_shape);
/* The same caller obligations as the Linux execute.  Success means one
 * thing on every call: the directory fsync and a final TERMINAL proof of
 * the graph directory.  From DUAL it first holds the old main through the
 * RETAINED_ROLLBACK evidence witness, revalidates it and unlinks the
 * rollback name; it then refuses if the held, evidence-proved object still
 * has a link.  That refusal detects interference during this call only; it
 * neither proves that the removed name was the old main nor that the old
 * main is gone.  A failure may leave TERMINAL, and a retry from fresh
 * journal and shape observations succeeds on its TERMINAL proof alone, even
 * if the old main survives outside the graph directory.  The rollback object
 * is never proved by its device and inode alone. */
wyrelog_error_t wyl_fact_graph_restore_darwin_selected_cleanup_execute
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes);
/* TERMINAL for a live graph after promotion (#1303 U6-11), read-only.
 * `facts.duckdb` is opened through the held directory and proved by
 * replacement_evidence, which must decode against replacement_uuid: the
 * volume UUID and ATTR_CMN_FILEID of the held directory and of the main,
 * under the ADR 0006 capability gate.  The namespace is then that main by
 * name, one link, 0600, owned, at most `facts.duckdb.lock` beside it,
 * which must not be expected_old_main by file ID, and nothing else.  No
 * size is pinned, because a live graph grows, and no journal device is
 * compared, because a remount or reboot may change it.  The main's bytes
 * are not read.  Argument refusals are INVALID before any filesystem
 * access; evidence for another operation is POLICY; no descriptor
 * escapes. */
wyrelog_error_t wyl_fact_graph_restore_darwin_published_terminal_prove
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *replacement_uuid,
    const WylFactGraphDarwinOperationEvidence *replacement_evidence,
    const WylFactArtifactInventoryIdentity *expected_old_main);
#endif
/* For a durable RESERVED row, classify the replacement basename once and
 * prove only the selected layout. A completed link may precede the policy
 * phase CAS after a crash. This is an observation, not sync evidence. */
wyrelog_error_t wyl_fact_graph_restore_post_publish_reserved_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout *out_layout,
    WylFactGraphProvisionedRestoreWitness **out_witness);
/* Linux post-PUBLISH effect. The caller supplies a durable COMMIT/PUBLISHED
 * reservation and keeps the root writer lease; this helper cannot establish
 * policy or journal authority. An error after link may leave the exact new
 * companion in place. Retry only with fresh authority and identities. */
wyrelog_error_t wyl_fact_graph_restore_companion_link_post_publish
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphProvisionedRestoreWitness **out_witness);
/* Effect variant for a journal-selected exact A or B layout. It never falls
 * back to the other layout if the namespace changes after classification.
 * A needs the freshly opened retained-old witness; B ignores it. */
wyrelog_error_t wyl_fact_graph_restore_companion_link_post_publish_for_layout
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (WylFactGraphProvisionedRestoreWitness,
    wyl_fact_graph_provisioned_restore_witness_free)
wyrelog_error_t wyl_fact_graph_stage_sync (WylFactGraphStage * stage);
wyrelog_error_t wyl_fact_graph_stage_publish (WylFactGraphDirectory *
    directory, WylFactGraphStage * stage);
wyrelog_error_t wyl_fact_graph_stage_abort (WylFactGraphDirectory * directory,
    WylFactGraphStage * stage);
void wyl_fact_graph_stage_clear (WylFactGraphStage * stage);

/* A manifest is captured under root writer authority and tenant quiescence.
 * Cleanup only unlinks the exact captured identities, never follows links,
 * and syncs parent directories before returning success. */
wyrelog_error_t wyl_fact_tenant_delete_manifest_prepare (
  WylFactGraphResolver *resolver, WylFactRootWriterLease *lease,
  const gchar *tenant, gchar **out_manifest);
wyrelog_error_t wyl_fact_tenant_delete_manifest_resume (
  WylFactGraphResolver *resolver, WylFactRootWriterLease *lease,
  const gchar *manifest,
  wyrelog_error_t (*checkpoint)(const gchar *, gpointer), gpointer data);

G_END_DECLS;
