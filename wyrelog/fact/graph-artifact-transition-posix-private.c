/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#endif
#include "fact/graph-artifact-transition-posix-private.h"
#include "fact/artifact-durability-posix-private.h"
#include "fact/graph-artifact-inventory-posix-private.h"

#include "fact/graph-artifact-transition-names-private.h"
#include "wyl-id-private.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * BOTH OF THESE ARE CONSEQUENCES OF THE RESTRICTIVE FEATURE-TEST PREAMBLE
 * ABOVE, and the precedent this file follows carries them for the same
 * reason.  Defining _POSIX_C_SOURCE explicitly stops glibc's features.h from
 * implying _DEFAULT_SOURCE, so __USE_MISC is unset and <unistd.h> does NOT
 * declare syscall; <sys/syscall.h> supplies the SYS_* constants only, never
 * the prototype.  And on Darwin renameatx_np is declared in <stdio.h> under
 * __DARWIN_C_LEVEL >= __DARWIN_C_FULL rather than in <sys/stat.h>, which
 * supplies RENAME_EXCL alone -- glib cannot bring it in transitively, because
 * only glib/gprintf.h includes <stdio.h> and glib.h does not include that.
 *
 * Without them Apple clang makes the implicit declaration a hard ERROR while
 * gcc still warns, so the file would build green on Linux and red on macOS --
 * and would become a Linux error the moment the runner image reaches gcc-14.
 */
#if defined(__linux__)
#include <sys/syscall.h>
extern long syscall (long, ...);
#endif

/*
 * THE ATOMIC-PAIR RULE, AND IT GOVERNS EVERY CAPABILITY CLASSIFICATION IN
 * THIS FILE RATHER THAN ANY ONE OF THEM.
 *
 * ENOTSUP and EOPNOTSUPP are ONE VALUE on Linux and TWO SPELLINGS OF ONE
 * MEANING on Darwin.  Wherever either appears in a capability classification,
 * BOTH must appear -- every row, every file.  Splitting them is never a
 * design choice, only an accident that Linux CI cannot see, because there the
 * two are indistinguishable and any test covering one covers the other.
 *
 * THE LIVE INSTANCE THAT PROVES IT IS IN THIS FILE'S OWN HISTORY: the
 * directory-flush row below shipped for one review round accepting
 * EOPNOTSUPP without ENOTSUP, in platform-neutral code that runs on Darwin,
 * where that gap turns a genuine capability gap into a probe failure.
 *
 * ONE OTHER LIVE SITE EXISTS, and one DORMANT one that is worth
 * distinguishing rather than counting:
 *   wyctl's Darwin F_FULLFSYNC probe accepts EINVAL/ENOTTY/ENOTSUP and misses
 *     EOPNOTSUPP.  It sits inside #ifdef __APPLE__, so the two spellings
 *     genuinely differ there and the gap can bite.
 *   the OFD-lock fallback in the policy lease accepts EINVAL/ENOSYS/
 *     EOPNOTSUPP and misses ENOTSUP -- but it sits inside
 *     #if defined(__linux__) && defined(F_OFD_SETLK), where the two are ONE
 *     VALUE, so the missing spelling is the same integer and that site cannot
 *     misbehave as written.  It is latent, not broken: it would only bite if
 *     that code were ever built for Darwin.  Both are out of scope here.
 *
 * For the same reason every such test must be an if-CHAIN and never a switch:
 * a switch listing both labels is a duplicate-case compile error on Linux.
 */

#define MT_SLOT_COUNT WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_COUNT
struct WylFactArtifactTransitionPosix
{
  /* Borrowed.  The provider neither closes the descriptor nor releases the
   * lease; both must outlive it. */
  gint graph_fd;
  gint root_fd;
  guint64 root_device;
  guint64 root_inode;
  guint64 graph_device;
  guint64 graph_inode;
  WylFactGraphResolver *resolver;
  const WylFactGraphDirectory *directory;
  WylFactRootWriterLease *lease;
  WylFactArtifactTransitionNames names;
  guint8 operation_uuid[WYL_ID_BYTES];
  WylFactArtifactTransitionPosixCapability capability;
};

static gboolean posix_fault_take
  (WylFactArtifactTransitionPosixTestFault fault);

static wyrelog_error_t
provider_revalidate_authority (const WylFactArtifactTransitionPosix *provider)
{
  struct stat root = { 0 };
  struct stat graph = { 0 };
  if (provider == NULL || provider->resolver == NULL
      || provider->root_fd < 0 || provider->graph_fd < 0)
    return WYRELOG_E_INVALID;
  wyrelog_error_t status = wyl_fact_root_writer_lease_authorizes_resolver
        (provider->lease, provider->resolver);
  if (status != WYRELOG_E_OK)
    return status;
  if (provider->resolver->device != provider->root_device
      || provider->resolver->inode != provider->root_inode
      || fstat (provider->root_fd, &root) != 0
      || fstat (provider->graph_fd, &graph) != 0)
    return WYRELOG_E_POLICY;
  if (!S_ISDIR (root.st_mode) || !S_ISDIR (graph.st_mode)
      || (root.st_mode & 07777) != 0700
      || (graph.st_mode & 07777) != 0700
      || root.st_uid != geteuid () || graph.st_uid != geteuid ()
      || (guint64) root.st_dev != provider->root_device
      || (guint64) root.st_ino != provider->root_inode
      || (guint64) graph.st_dev != provider->graph_device
      || (guint64) graph.st_ino != provider->graph_inode)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
inventory_provider_revalidate (gpointer user_data)
{
  return provider_revalidate_authority (user_data);
}

static void
inventory_provider_before_end (gint graph_fd, gpointer user_data)
{
  WylFactArtifactTransitionPosix *provider = user_data;
  if (provider != NULL
      && posix_fault_take
        (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_CAPTURE_PRE_FINALIZE_MUTATE_STAGE))
    (void) fchmodat (graph_fd, provider->names.stage, 0400, 0);
}

static gint transition_posix_test_fault;
static gint transition_posix_consumed_test_fault;
static gint transition_posix_test_rename_errno;
static gint transition_posix_test_flush_errno;
static gint transition_posix_test_retire_flush_errno;
static WylFactArtifactTransitionPosixTestPostOpenHook
    transition_posix_test_post_open_hook;
static gpointer transition_posix_test_post_open_data;
static void (*transition_posix_recovery_post_sync_hook) (gint, gpointer);
static gpointer transition_posix_recovery_post_sync_data;

/*
 * Read-and-clear.  g_atomic_int_exchange would say this in one call but is
 * glib 2.74+, and this file cannot be compiled on the maintainer host to
 * check that, so it uses the pair that has always existed.  The seam is
 * test-only and single-threaded, so the two steps are equivalent here.
 *
 * IT CLEARS ON CONSUMPTION ONLY.  A level set for a seam that never fires --
 * the probe failing at preclean or create before it reaches the rename --
 * SURVIVES.  Both callers here always reach their seam, so nothing leaks
 * today, but the fixture's own resets are what make that true in general and
 * are load-bearing rather than belt-and-braces.
 */
static gint
posix_take_level (gint *level)
{
  gint value = g_atomic_int_get (level);
  g_atomic_int_set (level, 0);
  return value;
}

static gboolean
posix_fault_take (WylFactArtifactTransitionPosixTestFault fault)
{
  gboolean consumed
    = g_atomic_int_compare_and_exchange (&transition_posix_test_fault, fault,
          WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE);
  if (consumed)
    g_atomic_int_set (&transition_posix_consumed_test_fault, fault);
  return consumed;
}

void
wyl_fact_artifact_transition_posix_set_test_fault
  (WylFactArtifactTransitionPosixTestFault fault)
{
  if (fault >= WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE && fault < WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_COUNT) {
    g_atomic_int_set (&transition_posix_consumed_test_fault,
        WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE);
    g_atomic_int_set (&transition_posix_test_fault, fault);
  }
}

void
wyl_fact_artifact_transition_posix_set_test_rename_errno (gint errno_value)
{
  g_atomic_int_set (&transition_posix_test_rename_errno, errno_value);
}

void
wyl_fact_artifact_transition_posix_set_test_flush_errno (gint errno_value)
{
  g_atomic_int_set (&transition_posix_test_flush_errno, errno_value);
}

void
wyl_fact_artifact_transition_posix_set_test_retire_flush_errno
  (gint errno_value)
{
  g_atomic_int_set (&transition_posix_test_retire_flush_errno, errno_value);
}

gboolean
wyl_fact_artifact_transition_posix_test_fault_was_consumed
  (WylFactArtifactTransitionPosixTestFault fault)
{
  return fault != WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE
         && g_atomic_int_compare_and_exchange
           (&transition_posix_consumed_test_fault, fault,
             WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE);
}

void
wyl_fact_artifact_transition_posix_set_test_post_open_hook
  (WylFactArtifactTransitionPosixTestPostOpenHook hook, gpointer user_data)
{
  transition_posix_test_post_open_hook = hook;
  transition_posix_test_post_open_data = user_data;
}

void
wyl_fact_artifact_transition_posix_set_recovery_post_sync_hook_for_test
  (void (*hook) (gint directory_fd, gpointer user_data), gpointer user_data)
{
  transition_posix_recovery_post_sync_hook = hook;
  transition_posix_recovery_post_sync_data = user_data;
}
#ifdef __APPLE__

static gint transition_posix_entry_lens_bypass;

void
wyl_fact_artifact_transition_posix_set_entry_lens_bypass_for_test
  (gboolean bypass)
{
  g_atomic_int_set (&transition_posix_entry_lens_bypass, bypass ? 1 : 0);
}
#endif

/*
 * A no-replace rename, owned by this backend, REPORTING ITS ERRNO RATHER THAN
 * A COLLAPSED RETURN.
 *
 * This is a third copy of a primitive the tree already carries twice, and it
 * exists only because neither existing copy is reachable: the artifact
 * namespace's is `static` in a 5652-line file and declared in no header, and
 * wyctl's is `static` too and takes a different signature.  Exporting the
 * namespace's would mean reaching into the #609 authority this unit is
 * deliberately built to leave alone.
 *
 * Owning the copy is what lets the probe classify from the errno itself.  The
 * namespace's version collapses ENOSYS, EINVAL, ENOENT and EEXIST onto one
 * value, and a probe inheriting that collapse cannot tell a genuine
 * capability gap from a name that was interfered with -- which is the exact
 * misclassification an out-of-band probe exists to prevent.
 *
 * ERRNO CAPTURE DISCIPLINE: errno is read on the line immediately after the
 * failing syscall and returned as a value.  Callers classify from THAT VALUE
 * and must never read errno themselves further down, because any intervening
 * libc call -- a g_free, a log line, a g_strdup on an error path -- may
 * clobber it.
 *
 * Returns 0 on success, otherwise the captured errno.
 */
static gint
transition_rename_no_replace (gint dirfd, const gchar *source,
    const gchar *destination)
{
#if defined(__linux__) && defined(SYS_renameat2)
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
  if (syscall (SYS_renameat2, dirfd, source, dirfd, destination,
      RENAME_NOREPLACE) == 0)
    return 0;
  return errno;
#elif defined(__APPLE__)
  if (renameatx_np (dirfd, source, dirfd, destination, RENAME_EXCL) == 0)
    return 0;
  return errno;
#else
  (void) dirfd;
  (void) source;
  (void) destination;
  /* No no-replace primitive on this target at all, which is the capability
   * gap itself rather than a failure to observe one. */
  return ENOSYS;
#endif
}

/* The graph directory or the lock, minted as the capture minted it: on
 * Apple through the directory's device lens, so in recorded space once the
 * directory is anchored after a remount (#1303), because the model requires
 * every entry on the directory's device.  FALSE when the lens refuses. */
static gboolean
identity_from_stat_container (const WylFactArtifactTransitionPosix *provider,
    const struct stat *st, WylFactArtifactInventoryIdentity *out_identity)
{
  *out_identity = (WylFactArtifactInventoryIdentity) {
    .domain = (guint64) st->st_dev,
    .object = (guint64) st->st_ino,
  };
#ifdef __APPLE__
  return wyl_fact_graph_darwin_lens_to_recorded
           (&provider->directory->darwin_lens, (guint64) st->st_dev,
             &out_identity->domain) == WYRELOG_E_OK;
#else
  (void) provider;
  return TRUE;
#endif
}

/* An entry identity, minted as the container above.  The test seam mints it
 * live instead, to exercise a domain-only miss. */
static gboolean
identity_from_stat_entry (const WylFactArtifactTransitionPosix *provider,
    const struct stat *st, WylFactArtifactInventoryIdentity *out_identity)
{
#ifdef __APPLE__
  if (g_atomic_int_get (&transition_posix_entry_lens_bypass)) {
    *out_identity = (WylFactArtifactInventoryIdentity) {
      .domain = (guint64) st->st_dev,
      .object = (guint64) st->st_ino,
    };
    return TRUE;
  }
#endif
  return identity_from_stat_container (provider, st, out_identity);
}

/* The effect of an entry whose identity is not the authorized one.  On an
 * anchored Darwin directory a miss on the same inode is a device-lens fault
 * rather than a different file, so the effect is UNKNOWN, which every caller
 * maps to BUSY without a journal write, never NOT_APPLIED (#1303). */
static WylFactArtifactMainTransitionEffect
execute_identity_miss_effect (const WylFactArtifactTransitionPosix *provider,
    const struct stat *st, const WylFactArtifactInventoryIdentity *expected)
{
#ifdef __APPLE__
  if (provider->directory->darwin_lens.active
      && (guint64) st->st_ino == expected->object)
    return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
#else
  (void) provider;
  (void) st;
  (void) expected;
#endif
  return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
}

/* ------------------------------------------------------------------ */
/* the capability probe                                                */
/* ------------------------------------------------------------------ */

/*
 * TRUE when both names are gone.  THE UNLINKS ARE DECISIVE AND THE FLUSH IS
 * DELIBERATELY NOT, which is a narrower rule than "check every return" and
 * the difference matters in both directions.
 *
 * An unlink that fails for anything but ENOENT is the section 7 hazard
 * itself: a probe name left resident is a non-fixed entry, so the inventory
 * gate's unknown-entry count would refuse EVERY future operation on this
 * graph.  probe_preclean fails closed on exactly that error and this path
 * must match it.
 *
 * The cleanup attempt is best-effort, but a failed barrier cannot let this
 * probe report a proven capability: a crash could resurrect an operation-
 * owned unknown name. A later probe can preclean it. Unsupported is preserved
 * as a typed capability gap; other cleanup failures return I/O failure.
 */
static WylFactArtifactDurabilityResult
probe_retire (gint graph_fd, const WylFactArtifactTransitionNames *names)
{
  if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_PROBE_RETIRE))
    return WYL_FACT_ARTIFACT_DURABILITY_ERROR;
  gboolean retired = TRUE;
  const gchar *targets[] = { names->probe, names->probe_moved };
  for (gsize index = 0; index < G_N_ELEMENTS (targets); index++) {
    if (unlinkat (graph_fd, targets[index], 0) != 0) {
      gint unlink_errno = errno;
      /* Already absent is the retired state, not a failure. */
      if (unlink_errno != ENOENT)
        retired = FALSE;
    }
  }
  if (!retired)
    return WYL_FACT_ARTIFACT_DURABILITY_ERROR;
  gint injected = posix_take_level (&transition_posix_test_retire_flush_errno);
  if (injected != 0) {
    if (injected == EINVAL || injected == ENOTSUP || injected == EOPNOTSUPP
#ifdef __APPLE__
        || injected == ENOTTY
#endif
        )
      return WYL_FACT_ARTIFACT_DURABILITY_UNSUPPORTED;
    return WYL_FACT_ARTIFACT_DURABILITY_ERROR;
  }
  return wyl_fact_artifact_durability_sync_fd (graph_fd);
}

/*
 * STEP 0 IS THE CRASH-RECOVERY PATH, AND WITHOUT IT THE PROBE BRICKS THE
 * GRAPH.  Retiring both names on the way out covers every path on which the
 * probe RETURNS; it does not cover the process dying between the create and
 * the retire.  A crash there leaves the probe file, the next probe for that
 * UUID gets EEXIST from O_EXCL, the probe fails and open () fails with it --
 * so that UUID can never probe again, the graph cannot even be INSPECTED, and
 * for every other operation the leftover is an unknown entry the inventory
 * gate refuses on permanently.  Nothing could clear it, because the only code
 * that retires it lives inside the probe that now fails before reaching it.
 *
 * Step 0 is licensed by exactly the argument that licenses the contract's own
 * RETIRE_STAGE and FINALIZE: both names derive from THIS operation's UUID, so
 * anything found at them is only this operation's own debris.  O_EXCL stays
 * and now means what it says, because step 0 has made the name absent.
 *
 * THE RESIDUAL, stated rather than glossed: a crashed probe still blocks
 * OTHER operations on that graph until either the same UUID probes again or
 * an operator clears the name.  A different UUID's provider must not touch
 * this UUID's names -- the same rule that keeps RETIRE_STAGE safe -- so this
 * belongs to #552's operator story.
 */
static wyrelog_error_t
probe_preclean (gint graph_fd, const WylFactArtifactTransitionNames *names)
{
  const gchar *targets[] = { names->probe, names->probe_moved };
  for (gsize index = 0; index < G_N_ELEMENTS (targets); index++) {
    if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_PROBE_PRECLEAN))
      return WYRELOG_E_IO;
    if (unlinkat (graph_fd, targets[index], 0) != 0) {
      gint unlink_errno = errno;
      if (unlink_errno != ENOENT)
        return WYRELOG_E_IO;
    }
  }
  return WYRELOG_E_OK;
}

/*
 * Classify the no-replace rename from ITS ERRNO.  One three-way table, no
 * platform conditionals -- the per-platform split this used to carry existed
 * only to work around a collapsed return value this backend no longer
 * inherits.
 *
 *   ENOSYS, EINVAL, ENOTSUP, EOPNOTSUPP -> the genuine capability gap.
 *   EEXIST, ENOENT                      -> the probe's OWN preconditions were
 *                                          violated: step 0 cleared both
 *                                          names and step 1 created the
 *                                          source, so something reached into
 *                                          them between step 0 and step 2.
 *                                          Not evidence about capability.
 *                                          The probe fails.
 *   anything else                       -> unclassified.  The probe fails.
 *
 * READING EINVAL AS "the flag is unsupported" IS STILL A CONSTRUCTION
 * ARGUMENT, and saying otherwise would overclaim.  EINVAL also means
 * genuinely invalid arguments; that reading is safe here ONLY BECAUSE THE
 * PROBE'S ARGUMENTS ARE FIXED LITERALS IT CONTROLS -- one dirfd it holds, two
 * names it derived, one flag constant.  It is a categorically stronger
 * argument than the old one, because it is about OUR OWN INPUTS rather than
 * about what other processes might do, but it is an argument and not an
 * observation.
 *
 * AN if-CHAIN AND NOT A switch, DELIBERATELY: ENOTSUP and EOPNOTSUPP are THE
 * SAME VALUE on Linux and DIFFERENT ON DARWIN, so a switch listing both would
 * be a duplicate-case compile error on Linux.  Both must appear, because with
 * only one of them a macOS filesystem returning the other would fall through
 * to "anything else" and a genuine capability gap would be reported as a
 * probe failure -- the macOS asymmetry this rewrite exists to remove,
 * reintroduced by a different route.
 */
static wyrelog_error_t
probe_classify_rename (gint rename_errno, gboolean *out_supported)
{
  if (rename_errno == 0) {
    *out_supported = TRUE;
    return WYRELOG_E_OK;
  }
  if (rename_errno == ENOSYS || rename_errno == EINVAL
      || rename_errno == ENOTSUP || rename_errno == EOPNOTSUPP) {
    *out_supported = FALSE;
    return WYRELOG_E_OK;
  }
  return WYRELOG_E_IO;
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_probe_capability
  (const WylFactGraphDirectory *directory, const gchar *operation_uuid,
    WylFactArtifactTransitionPosixCapability *out_capability)
{
  if (out_capability != NULL)
    *out_capability = (WylFactArtifactTransitionPosixCapability) {
      .no_replace_supported = FALSE,
      .directory_flush
        = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNPROVEN,
    };
  if (directory == NULL || out_capability == NULL || directory->graph_fd < 0)
    return WYRELOG_E_INVALID;

  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t status
    = wyl_fact_artifact_transition_names_derive (operation_uuid, &names);
  if (status != WYRELOG_E_OK)
    return status;

  gint graph_fd = directory->graph_fd;
  gboolean supported = FALSE;
  status = probe_preclean (graph_fd, &names);
  if (status != WYRELOG_E_OK)
    goto done;

  gint probe_fd = -1;
  if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_PROBE_CREATE)) {
    /* No errno is set here on purpose: this path never classifies by errno.
     * It fails on probe_fd < 0 and reports IO unconditionally, because
     * without a created source the rename's errno says nothing about the
     * flag.  Writing the global would be a dead store and would suggest a
     * classification that does not happen. */
  } else {
    probe_fd = openat (graph_fd, names.probe,
            O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  }
  if (probe_fd < 0) {
    status = WYRELOG_E_IO;
    goto done;
  }
  close (probe_fd);

  gint rename_errno;
  if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_PROBE_RENAME)) {
    /* Take-and-disarm, like the one-shot fault beside it -- but the clear
     * happens HERE, on consumption, so it bounds nothing when this arm is
     * never reached.  See posix_take_level. */
    gint injected = posix_take_level (&transition_posix_test_rename_errno);
    rename_errno = injected != 0 ? injected : ENOSYS;
  } else {
    rename_errno = transition_rename_no_replace (graph_fd, names.probe,
            names.probe_moved);
  }
  status = probe_classify_rename (rename_errno, &supported);
  if (status != WYRELOG_E_OK)
    goto done;

  /*
   * Directory-flush capability, same run.  EINVAL, ENOTSUP and EOPNOTSUPP are
   * the "this filesystem cannot prove a flush" answers; anything else is a
   * real failure and the probe must not paper over it.
   *
   * THIS ROW MUST ACCEPT THE SAME PAIR THE RENAME ROW DOES, and for the same
   * reason: ENOTSUP and EOPNOTSUPP are one value on Linux and two spellings
   * of "operation not supported" on Darwin, so accepting only one lets a
   * macOS filesystem with a genuine capability gap fall through to a PROBE
   * FAILURE.  The two outcomes are not both merely conservative --
   * UNSUPPORTED claims nothing and still blocks PUBLISHED_DURABLE, requiring
   * an explicit acknowledgement to finalize, whereas a probe failure means
   * that filesystem cannot run a restore AT ALL.  An if-chain and not a
   * switch, because on Linux the pair would be a duplicate-case error.
   *
   * The shared helper captures errno at the syscall and returns a classified
   * result, so this branch never reads a stale process-global errno value.
   */
  WylFactArtifactDurabilityResult flush_result;
  if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_PROBE_DIRECTORY_FSYNC)) {
    /* Take-and-disarm, as above. */
    gint injected = posix_take_level (&transition_posix_test_flush_errno);
    flush_result = injected != 0
        ? wyl_fact_artifact_durability_classify_directory_fsync_errno
          (injected)
        : WYL_FACT_ARTIFACT_DURABILITY_ERROR;
  } else {
    flush_result = wyl_fact_artifact_durability_sync_fd (graph_fd);
  }
  if (flush_result == WYL_FACT_ARTIFACT_DURABILITY_PROVEN) {
    out_capability->directory_flush
      = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN;
  } else if (flush_result == WYL_FACT_ARTIFACT_DURABILITY_UNSUPPORTED) {
    out_capability->directory_flush
      = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNSUPPORTED;
  } else {
    status = WYRELOG_E_IO;
    goto done;
  }
  out_capability->no_replace_supported = supported;

done:
  /* The probe's two names are operation-owned artifacts, so they must have a
   * retirement path on EVERY exit -- success, unsupported, and every error.
   * A probe that leaves either behind poisons the inventory gate's
   * unknown-entry count for every future operation on this graph, exactly as
   * a stranded stage would. */
  WylFactArtifactDurabilityResult retire_result
    = probe_retire (graph_fd, &names);
  wyl_fact_artifact_transition_names_clear (&names);
  /*
   * A RETIRE THAT GENUINELY FAILED MUST NOT REPORT SUCCESS.  Dropping the
   * unlink return here would hand back WYRELOG_E_OK with a probe name
   * resident, and that name is a non-fixed entry -- so the inventory gate's
   * unknown-entry count would then refuse EVERY future operation on this
   * graph.  probe_preclean fails closed on exactly the same error and this
   * path must match it.  Ordered so it reports the failure without masking an
   * earlier, more specific one.
   */
  if (retire_result == WYL_FACT_ARTIFACT_DURABILITY_ERROR
      && status == WYRELOG_E_OK)
    status = WYRELOG_E_IO;
  else if (retire_result == WYL_FACT_ARTIFACT_DURABILITY_UNSUPPORTED
      && status == WYRELOG_E_OK) {
    /* Preserve the typed capability gap, while ensuring the probe can never
     * claim a durable directory barrier after its own retirement failed. */
    out_capability->directory_flush
      = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNSUPPORTED;
  }
  if (status != WYRELOG_E_OK)
    *out_capability = (WylFactArtifactTransitionPosixCapability) {
      .no_replace_supported = FALSE,
      .directory_flush
        = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNPROVEN,
    };
  return status;
}

/* ------------------------------------------------------------------ */
/* open / observe / free                                               */
/* ------------------------------------------------------------------ */

wyrelog_error_t
wyl_fact_artifact_transition_posix_open
  (WylFactGraphResolver *resolver, const WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    const gchar *operation_uuid,
    const WylFactArtifactTransitionPosixCapability *capability,
    WylFactArtifactTransitionPosix **out_provider)
{
  if (out_provider != NULL)
    *out_provider = NULL;
  if (resolver == NULL || directory == NULL || lease == NULL
      || capability == NULL || out_provider == NULL || resolver->fd < 0
      || directory->root_fd < 0 || directory->graph_fd < 0)
    return WYRELOG_E_INVALID;

  wyrelog_error_t status
    = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (status != WYRELOG_E_OK)
    return status;
  if (resolver->device != directory->root_device
      || resolver->inode != directory->root_inode)
    return WYRELOG_E_POLICY;

  WylFactArtifactTransitionNames names = { 0 };
  status = wyl_fact_artifact_transition_names_derive (operation_uuid, &names);
  if (status != WYRELOG_E_OK)
    return status;
  wyl_id_t id;
  if (wyl_id_parse (operation_uuid, &id) != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return WYRELOG_E_INVALID;
  }

  WylFactArtifactTransitionPosix *provider
    = g_new0 (WylFactArtifactTransitionPosix, 1);
  provider->root_fd = directory->root_fd;
  provider->graph_fd = directory->graph_fd;
  provider->root_device = directory->root_device;
  provider->root_inode = directory->root_inode;
  provider->graph_device = directory->graph_device;
  provider->graph_inode = directory->graph_inode;
  provider->resolver = resolver;
  provider->directory = directory;
  provider->lease = lease;
  provider->names = names;
  provider->capability = *capability;
  memcpy (provider->operation_uuid, id.bytes,
      sizeof provider->operation_uuid);
  status = provider_revalidate_authority (provider);
  if (status != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_posix_free (provider);
    return status;
  }
  *out_provider = provider;
  return WYRELOG_E_OK;
}

void
wyl_fact_artifact_transition_posix_free
  (WylFactArtifactTransitionPosix *provider)
{
  if (provider == NULL)
    return;
  wyl_fact_artifact_transition_names_clear (&provider->names);
  g_free (provider);
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_observe
  (WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  return wyl_fact_artifact_transition_posix_capture (provider, lifecycle,
             &snapshot, out_observation);
}

static wyrelog_error_t
capture_internal
  (WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    const WylFactArtifactInventoryPosixOldPair *old_pair,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  WylFactArtifactInventorySnapshot *snapshot = NULL;
  WylFactArtifactMainTransitionEntryEvidence entries[MT_SLOT_COUNT] = { 0 };
  if (out_snapshot != NULL)
    *out_snapshot = NULL;
  if (out_observation != NULL)
    *out_observation = (WylFactArtifactMainTransitionObservation) { 0 };
  if (provider == NULL || lifecycle == NULL || out_snapshot == NULL
      || out_observation == NULL)
    return WYRELOG_E_INVALID;
  if (posix_fault_take
        (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_OBSERVE_DIRECTORY_FSTAT))
    return WYRELOG_E_IO;
  wyrelog_error_t status = provider_revalidate_authority (provider);
  if (status != WYRELOG_E_OK)
    return status;
  if (posix_fault_take
        (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_OBSERVE_LEASE_FSTAT))
    return WYRELOG_E_IO;
  if (posix_fault_take
        (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_OBSERVE_SLOT_OPEN))
    return WYRELOG_E_IO;
  gint guard_fd = openat (provider->graph_fd,
          WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME,
          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (guard_fd < 0)
    return WYRELOG_E_IO;
  struct stat guard = { 0 };
  if (fstat (guard_fd, &guard) != 0 || !S_ISREG (guard.st_mode)
      || guard.st_nlink != 1 || (guard.st_mode & 07777) != 0600
      || guard.st_uid != geteuid ()) {
    close (guard_fd);
    return WYRELOG_E_POLICY;
  }
#ifdef __APPLE__
  status = wyl_fact_artifact_inventory_posix_capture_with_old_pair_lens
        (provider->graph_fd, geteuid (), guard_fd, provider->names.stage,
          provider->names.rollback, old_pair,
          &provider->directory->darwin_lens, inventory_provider_revalidate,
          inventory_provider_before_end, provider, &snapshot, entries);
#else
  status = wyl_fact_artifact_inventory_posix_capture_with_old_pair
        (provider->graph_fd, geteuid (), guard_fd, provider->names.stage,
          provider->names.rollback, old_pair, inventory_provider_revalidate,
          inventory_provider_before_end, provider, &snapshot, entries);
#endif
  close (guard_fd);
  if (status != WYRELOG_E_OK) {
    g_clear_pointer (&snapshot, wyl_fact_artifact_inventory_snapshot_free);
    return status;
  }
  WylFactArtifactInventoryObservation inventory = { 0 };
  if (!wyl_fact_artifact_inventory_snapshot_get_observation (snapshot,
      &inventory)) {
    wyl_fact_artifact_inventory_snapshot_free (snapshot);
    return WYRELOG_E_POLICY;
  }
  WylFactArtifactMainTransitionObservation observation = {
    .directory_identity = inventory.directory_identity,
    .lease_identity = inventory.guard_identity,
    .sealed = lifecycle->sealed,
    .main_binding_live = lifecycle->main_binding_live,
    .no_replace_supported = provider->capability.no_replace_supported,
  };
  memcpy (observation.operation_uuid, provider->operation_uuid,
      sizeof observation.operation_uuid);
  memcpy (observation.entries, entries, sizeof observation.entries);
  if (posix_fault_take
        (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_OBSERVE_SLOT_SUBSTITUTE)) {
    observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN]
      = (WylFactArtifactMainTransitionEntryEvidence) {
      .present = TRUE,
      .reparse = TRUE,
      };
  }
  *out_snapshot = snapshot;
  *out_observation = observation;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_capture
  (WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  return capture_internal (provider, lifecycle, NULL, out_snapshot,
             out_observation);
}

static WylFactArtifactMainTransitionOldWitness
old_witness_marker (WylFactGraphProvisionedRestoreSlot slot)
{
  return slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
    ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_MAIN
    : WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_ROLLBACK;
}

static WylFactArtifactMainTransitionSlot
old_witness_entry_slot (WylFactGraphProvisionedRestoreSlot slot)
{
  return slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
    ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN
    : WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK;
}

static wyrelog_error_t
open_restore_witness (WylFactArtifactTransitionPosix *provider,
    const gchar *provisioning_uuid,
    const WylFactArtifactMainTransitionRequest *request,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  if (provider == NULL || provisioning_uuid == NULL || request == NULL
      || request->operation_uuid == NULL || request->expected_main_absent
      || out_witness == NULL
      || (slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      && slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK))
    return WYRELOG_E_INVALID;
  wyl_id_t id = { 0 };
  if (wyl_id_parse (request->operation_uuid, &id) != WYRELOG_E_OK
      || memcmp (id.bytes, provider->operation_uuid,
      sizeof provider->operation_uuid) != 0)
    return WYRELOG_E_POLICY;
  return wyl_fact_graph_provisioned_restore_witness_open
           ((WylFactGraphDirectory *) provider->directory,
             provisioning_uuid, request->operation_uuid,
             &request->expected_main_identity, slot, out_witness);
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_capture_provisioned
  (WylFactArtifactTransitionPosix *provider,
    const gchar *provisioning_uuid,
    const WylFactArtifactMainTransitionRequest *request,
    WylFactGraphProvisionedRestoreSlot slot,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  if (out_snapshot != NULL)
    *out_snapshot = NULL;
  if (out_observation != NULL)
    *out_observation = (WylFactArtifactMainTransitionObservation) { 0 };
  if (out_snapshot == NULL || out_observation == NULL)
    return WYRELOG_E_INVALID;
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  wyrelog_error_t rc = open_restore_witness (provider, provisioning_uuid,
          request, slot, &witness);
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  if (rc == WYRELOG_E_OK){
    WylFactArtifactInventoryPosixOldPair old_pair = {
      .slot = old_witness_entry_slot (slot),
      .identity = request->expected_main_identity,
    };
    rc = capture_internal (provider, lifecycle, &old_pair, &snapshot,
            &observation);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            provider->directory);
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylFactArtifactMainTransitionEntryEvidence *old
    = &observation.entries[old_witness_entry_slot (slot)];
  if (!old->present || old->reparse || old->link_count != 2
      || old->owner_state
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&old->identity,
      &request->expected_main_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&request->directory_identity, &observation.directory_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&request->lease_identity, &observation.lease_identity))
    return WYRELOG_E_POLICY;
  observation.old_main_witness = old_witness_marker (slot);
  *out_snapshot = g_steal_pointer (&snapshot);
  *out_observation = observation;
  return WYRELOG_E_OK;
}
#ifdef __APPLE__

wyrelog_error_t
wyl_fact_artifact_transition_posix_capture_provisioned_with_evidence
  (WylFactArtifactTransitionPosix *provider,
    const gchar *provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *evidence,
    const WylFactArtifactMainTransitionRequest *request,
    WylFactGraphProvisionedRestoreSlot slot,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactInventorySnapshot **out_snapshot,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  if (out_snapshot != NULL)
    *out_snapshot = NULL;
  if (out_observation != NULL)
    *out_observation = (WylFactArtifactMainTransitionObservation) { 0 };
  if (out_snapshot == NULL || out_observation == NULL || provider == NULL
      || provisioning_uuid == NULL || evidence == NULL || request == NULL
      || request->operation_uuid == NULL || request->expected_main_absent
      || (slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      && slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK))
    return WYRELOG_E_INVALID;
  wyl_id_t id = { 0 };
  if (wyl_id_parse (request->operation_uuid, &id) != WYRELOG_E_OK
      || memcmp (id.bytes, provider->operation_uuid,
      sizeof provider->operation_uuid) != 0)
    return WYRELOG_E_POLICY;
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  wyrelog_error_t rc =
      wyl_fact_graph_provisioned_restore_witness_open_with_evidence
        ((WylFactGraphDirectory *) provider->directory, provisioning_uuid,
          evidence, request->operation_uuid, &request->expected_main_identity,
          slot, &witness);
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  /* The Darwin old main is an ordinary one-link regular file under the final
   * or the rollback name, so the inventory sees it without an old-pair
   * exception. */
  if (rc == WYRELOG_E_OK)
    rc = capture_internal (provider, lifecycle, NULL, &snapshot,
            &observation);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            provider->directory);
  if (rc != WYRELOG_E_OK)
    return rc;
  const WylFactArtifactMainTransitionEntryEvidence *old
    = &observation.entries[old_witness_entry_slot (slot)];
  if (!old->present || old->reparse || old->link_count != 1
      || old->owner_state
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&old->identity,
      &request->expected_main_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&request->directory_identity, &observation.directory_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&request->lease_identity, &observation.lease_identity))
    return WYRELOG_E_POLICY;
  /* old_main_witness stays NONE: the model licenses a second link through
   * that marker, and a Darwin main has none.  The proof is out of band. */
  *out_snapshot = g_steal_pointer (&snapshot);
  *out_observation = observation;
  return WYRELOG_E_OK;
}
#endif

/* ------------------------------------------------------------------ */
/* mutation executor                                                  */
/* ------------------------------------------------------------------ */

static WylFactArtifactMainTransitionEffect
execute_classify_rename (gint rename_errno)
{
  if (rename_errno == 0)
    return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED;
  if (rename_errno == EEXIST || rename_errno == ENOENT
      || rename_errno == EINVAL || rename_errno == EISDIR
      || rename_errno == ENOTDIR || rename_errno == EXDEV
      || rename_errno == EACCES || rename_errno == EPERM
      || rename_errno == EROFS || rename_errno == EMLINK
      || rename_errno == ENOSYS || rename_errno == ENOTSUP
      || rename_errno == EOPNOTSUPP)
    return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
  return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
}

static gboolean
execute_open_expected (const WylFactArtifactTransitionPosix *provider,
    const gchar *name,
    const WylFactArtifactMainTransitionEntryEvidence *expected,
    guint expected_links,
    WylFactArtifactTransitionPosixTestFault open_fault,
    gboolean absent_is_applied, gint *out_fd,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  *out_fd = -1;
  gint fd = -1;
  gint open_errno = 0;
  if (open_fault != WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE && posix_fault_take (open_fault)) {
    open_errno = EIO;
  } else {
    fd = openat (provider->graph_fd, name,
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    open_errno = fd < 0 ? errno : 0;
  }
  if (fd < 0) {
    if (open_errno == ENOENT) {
      *out_effect = absent_is_applied
        ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
        : WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
    } else if (open_errno == ELOOP || open_errno == EACCES
        || open_errno == EPERM || open_errno == ENOTDIR) {
      *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
    } else {
      *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    }
    return FALSE;
  }

  struct stat st = { 0 };
  if (fstat (fd, &st) != 0) {
    close (fd);
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    return FALSE;
  }
  WylFactArtifactInventoryIdentity identity = { 0 };
  gboolean same_identity = identity_from_stat_entry (provider, &st, &identity)
      && wyl_fact_artifact_inventory_identity_equal (&identity,
          &expected->identity);
  if (!same_identity) {
    close (fd);
    *out_effect = execute_identity_miss_effect (provider, &st,
            &expected->identity);
    return FALSE;
  }
  if (!expected->present || expected->reparse
      || expected->link_count != expected_links
      || expected->owner_state
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !S_ISREG (st.st_mode) || st.st_uid != geteuid ()
      || (st.st_mode & 07777) != 0600
      || (guint) st.st_nlink != expected_links) {
    close (fd);
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
    return FALSE;
  }

  if (posix_fault_take
        (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_ENTRY_SUBSTITUTE)
      && transition_posix_test_post_open_hook != NULL)
    transition_posix_test_post_open_hook (provider->graph_fd, name,
        transition_posix_test_post_open_data);

  *out_fd = fd;
  return TRUE;
}

static gboolean
execute_name_still_expected (const WylFactArtifactTransitionPosix *provider,
    const gchar *name,
    const WylFactArtifactMainTransitionEntryEvidence *expected,
    guint expected_links,
    gboolean absent_is_applied,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  struct stat st = { 0 };
  if (fstatat (provider->graph_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    gint stat_errno = errno;
    *out_effect = stat_errno == ENOENT && absent_is_applied
      ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      : stat_errno == ENOENT
      ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED
      : WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    return FALSE;
  }
  WylFactArtifactInventoryIdentity identity = { 0 };
  if (!identity_from_stat_entry (provider, &st, &identity)
      || !wyl_fact_artifact_inventory_identity_equal (&identity,
      &expected->identity)) {
    *out_effect = execute_identity_miss_effect (provider, &st,
            &expected->identity);
    return FALSE;
  }
  if (!S_ISREG (st.st_mode) || st.st_uid != geteuid ()
      || (st.st_mode & 07777) != 0600
      || (guint) st.st_nlink != expected_links) {
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
    return FALSE;
  }
  return TRUE;
}

static wyrelog_error_t
execute_verify_authorization
  (const WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactMainTransitionObservation *authorized)
{
  struct stat directory = { 0 };
  if (fstat (provider->graph_fd, &directory) != 0)
    return WYRELOG_E_IO;
  WylFactArtifactInventoryIdentity directory_identity = { 0 };
  if (!identity_from_stat_container (provider, &directory,
      &directory_identity)
      || !wyl_fact_artifact_inventory_identity_equal (&directory_identity,
      &authorized->directory_identity))
    return WYRELOG_E_POLICY;

  struct stat lock = { 0 };
  if (fstatat (provider->graph_fd, WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME,
      &lock, AT_SYMLINK_NOFOLLOW) != 0)
    return WYRELOG_E_IO;
  WylFactArtifactInventoryIdentity lease_identity = { 0 };
  if (!identity_from_stat_container (provider, &lock, &lease_identity)
      || !wyl_fact_artifact_inventory_identity_equal (&lease_identity,
      &authorized->lease_identity))
    return WYRELOG_E_POLICY;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
execute_rename (const WylFactArtifactTransitionPosix *provider,
    const gchar *source, const gchar *destination,
    const WylFactArtifactMainTransitionEntryEvidence *expected_source,
    guint expected_links,
    WylFactArtifactTransitionPosixTestFault fault,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  gint source_fd = -1;
  if (!execute_open_expected (provider, source, expected_source,
      expected_links,
      WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_NONE, FALSE, &source_fd, out_effect))
    return WYRELOG_E_OK;
  if (!execute_name_still_expected (provider, source, expected_source,
      expected_links,
      FALSE, out_effect)) {
    close (source_fd);
    return WYRELOG_E_OK;
  }

  gint rename_errno;
  if (posix_fault_take (fault)) {
    gint injected = posix_take_level (&transition_posix_test_rename_errno);
    rename_errno = injected != 0 ? injected : EEXIST;
  } else {
    rename_errno = transition_rename_no_replace (provider->graph_fd, source,
            destination);
  }
  close (source_fd);
  *out_effect = execute_classify_rename (rename_errno);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
execute_sync_file (const WylFactArtifactTransitionPosix *provider,
    const gchar *name,
    const WylFactArtifactMainTransitionEntryEvidence *expected,
    guint expected_links,
    WylFactArtifactTransitionPosixTestFault open_fault,
    WylFactArtifactTransitionPosixTestFault fsync_fault,
    WylFactArtifactMainTransitionDurability *out_durability,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  *out_durability = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNPROVEN;
  gint fd = -1;
  if (!execute_open_expected (provider, name, expected, expected_links,
      open_fault,
      FALSE, &fd, out_effect))
    return WYRELOG_E_OK;

  gint flush_res;
  gint flush_errno;
  if (posix_fault_take (fsync_fault)) {
    gint injected = posix_take_level (&transition_posix_test_flush_errno);
    flush_res = -1;
    flush_errno = injected != 0 ? injected : EIO;
  } else {
    flush_res = wyl_fact_artifact_durability_sync_fd (fd)
        == WYL_FACT_ARTIFACT_DURABILITY_PROVEN ? 0 : -1;
    flush_errno = flush_res == 0 ? 0 : errno;
  }
  close (fd);

  if (flush_res == 0) {
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED;
    *out_durability = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN;
    return WYRELOG_E_OK;
  }
#if defined(__APPLE__)
  if (flush_errno == EBADF)
#else
  if (flush_errno == EBADF || flush_errno == EINVAL)
#endif
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
  else
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
execute_sync_dir (const WylFactArtifactTransitionPosix *provider,
    WylFactArtifactTransitionPosixTestFault fsync_fault,
    WylFactArtifactMainTransitionDurability *out_durability,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  *out_durability = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNPROVEN;
  WylFactArtifactDurabilityResult flush_result;
  if (posix_fault_take (fsync_fault)) {
    gint injected = posix_take_level (&transition_posix_test_flush_errno);
    flush_result = injected != 0
        ? wyl_fact_artifact_durability_classify_directory_fsync_errno
          (injected)
        : WYL_FACT_ARTIFACT_DURABILITY_ERROR;
  } else {
    flush_result = wyl_fact_artifact_durability_sync_fd
          (provider->graph_fd);
  }

  if (flush_result == WYL_FACT_ARTIFACT_DURABILITY_PROVEN) {
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED;
    *out_durability = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_PROVEN;
    return WYRELOG_E_OK;
  }

  if (provider->capability.directory_flush
      == WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNSUPPORTED
      && flush_result == WYL_FACT_ARTIFACT_DURABILITY_UNSUPPORTED) {
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED;
    *out_durability = WYL_FACT_ARTIFACT_MAIN_TRANSITION_DURABILITY_UNSUPPORTED;
    return WYRELOG_E_OK;
  }

  *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
execute_delete_and_sync_dir (const WylFactArtifactTransitionPosix *provider,
    const gchar *name,
    const WylFactArtifactMainTransitionEntryEvidence *expected,
    guint expected_links,
    WylFactArtifactTransitionPosixTestFault verify_fault,
    WylFactArtifactTransitionPosixTestFault unlink_fault,
    WylFactArtifactTransitionPosixTestFault sync_fault,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  gint fd = -1;
  gboolean force_sync_failure = FALSE;
  if (!execute_open_expected (provider, name, expected, expected_links,
      verify_fault,
      TRUE, &fd, out_effect)) {
    if (*out_effect != WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
      return WYRELOG_E_OK;
    goto sync_directory;
  }
  if (!execute_name_still_expected (provider, name, expected,
      expected_links, TRUE,
      out_effect)) {
    close (fd);
    if (*out_effect != WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
      return WYRELOG_E_OK;
    goto sync_directory;
  }

  gint unlink_res;
  gint unlink_errno;
  if (posix_fault_take (unlink_fault)) {
    unlink_res = -1;
    unlink_errno = EIO;
  } else if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_DELETE_UNLINK_ENOENT_SYNC)) {
    /* Model a peer removing the verified name before unlinkat, then a
     * failed directory flush for the resulting ENOENT path. */
    unlink_res = -1;
    unlink_errno = unlinkat (provider->graph_fd, name, 0) == 0 ? ENOENT : errno;
    force_sync_failure = TRUE;
  } else {
    unlink_res = unlinkat (provider->graph_fd, name, 0);
    unlink_errno = unlink_res == 0 ? 0 : errno;
  }
  close (fd);
  if (unlink_res != 0 && unlink_errno != ENOENT) {
    if (unlink_errno == EISDIR || unlink_errno == EPERM
        || unlink_errno == EACCES || unlink_errno == EROFS
        || unlink_errno == ENOTDIR)
      *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
    else
      *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
    return WYRELOG_E_OK;
  }

sync_directory:
  /* A prior attempt may have removed an already absent name without making
   * its directory update durable. Only a successful flush earns APPLIED. */
  gint flush_res;
  if (force_sync_failure || posix_fault_take (sync_fault)) {
    (void) posix_take_level (&transition_posix_test_flush_errno);
    flush_res = -1;
  } else
    flush_res = wyl_fact_artifact_durability_sync_fd (provider->graph_fd)
        == WYL_FACT_ARTIFACT_DURABILITY_PROVEN ? 0 : -1;
  *out_effect = flush_res == 0
      ? WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED
      : WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
execute_verified
  (WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactMainTransitionObservation *authorized,
    WylFactArtifactMainTransitionOp op,
    WylFactArtifactMainTransitionEffect *out_effect,
    WylFactArtifactMainTransitionDurabilityEvidence *out_durability,
    WylFactGraphProvisionedRestoreWitness *witness)
{
  if (out_effect != NULL)
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED;
  if (out_durability != NULL)
    *out_durability = (WylFactArtifactMainTransitionDurabilityEvidence) { 0 };
  if (provider == NULL || authorized == NULL || out_effect == NULL
      || out_durability == NULL
      || provider->graph_fd < 0)
    return WYRELOG_E_INVALID;
  if (op <= WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_INSPECT
      || op >= WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_COUNT)
    return WYRELOG_E_INVALID;
  if (memcmp (provider->operation_uuid, authorized->operation_uuid,
      sizeof provider->operation_uuid) != 0)
    return WYRELOG_E_INVALID;
  if ((witness == NULL
      && authorized->old_main_witness
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_NONE)
      || (witness != NULL
      && authorized->old_main_witness
      == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_NONE))
    return WYRELOG_E_POLICY;

  if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_LEASE_VERIFY))
    return WYRELOG_E_POLICY;
  wyrelog_error_t status = provider_revalidate_authority (provider);
  if (status != WYRELOG_E_OK)
    return status;
  status = execute_verify_authorization (provider, authorized);
  if (status != WYRELOG_E_OK)
    return status;
  if (witness != NULL) {
    status = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            provider->directory);
    if (status != WYRELOG_E_OK)
      return status;
  }
  guint main_links = witness != NULL
      && authorized->old_main_witness
      == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_MAIN ? 2u : 1u;
  guint rollback_links = witness != NULL
      && authorized->old_main_witness
      == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_ROLLBACK ? 2u : 1u;

  switch (op) {
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED:
      return execute_sync_file (provider, provider->names.stage,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE],
                 1,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_SYNC_STAGED_OPEN,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_SYNC_STAGED_FSYNC,
                 &out_durability->staged_file, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN:
      return execute_rename (provider, WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                 provider->names.rollback,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN],
                 main_links,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETAIN_RENAME, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE:
      return execute_sync_file (provider, provider->names.rollback,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK],
                 rollback_links,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_SYNC_ROLLBACK_OPEN,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_SYNC_ROLLBACK_FSYNC,
                 &out_durability->rollback_file, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR:
      return execute_sync_dir (provider,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_SYNC_RETAIN_DIR_FSYNC,
                 &out_durability->directory_after_retain, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH:
      return execute_rename (provider, provider->names.stage,
                 WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE],
                 1,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_PUBLISH_RENAME, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR:
      return execute_sync_dir (provider,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_SYNC_PUBLISH_DIR_FSYNC,
                 &out_durability->directory_after_publish, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_ROLLBACK:
      return execute_rename (provider, provider->names.rollback,
                 WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK],
                 rollback_links,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_ROLLBACK_RENAME, out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE:
      return execute_delete_and_sync_dir (provider, provider->names.stage,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE],
                 1,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETIRE_STAGE_VERIFY,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETIRE_STAGE_UNLINK,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETIRE_STAGE_SYNC_DIR,
                 out_effect);
    case WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE:
      return execute_delete_and_sync_dir (provider, provider->names.rollback,
                 &authorized->entries
                 [WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK],
                 rollback_links,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_FINALIZE_VERIFY,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_FINALIZE_UNLINK,
                 WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_FINALIZE_SYNC_DIR,
                 out_effect);
    default:
      return WYRELOG_E_INVALID;
  }
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_execute
  (WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactMainTransitionObservation *authorized,
    WylFactArtifactMainTransitionOp op,
    WylFactArtifactMainTransitionEffect *out_effect,
    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)
{
  return execute_verified (provider, authorized, op, out_effect,
             out_durability, NULL);
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_execute_provisioned
  (WylFactArtifactTransitionPosix *provider,
    const gchar *provisioning_uuid,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactMainTransitionObservation *authorized,
    WylFactArtifactMainTransitionOp op,
    WylFactArtifactMainTransitionEffect *out_effect,
    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)
{
  if (out_effect != NULL)
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  if (out_durability != NULL)
    *out_durability = (WylFactArtifactMainTransitionDurabilityEvidence) { 0 };
  if (provider == NULL || request == NULL || authorized == NULL
      || out_effect == NULL || out_durability == NULL)
    return WYRELOG_E_INVALID;
  WylFactGraphProvisionedRestoreSlot slot;
  if (authorized->old_main_witness
      == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_MAIN)
    slot = WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN;
  else if (authorized->old_main_witness
      == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_ROLLBACK)
    slot = WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK;
  else
    return WYRELOG_E_POLICY;
  if (op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE)
    return WYRELOG_E_POLICY;
  const WylFactArtifactMainTransitionEntryEvidence *old
    = &authorized->entries[old_witness_entry_slot (slot)];
  if (!old->present || old->link_count != 2
      || !wyl_fact_artifact_inventory_identity_equal (&old->identity,
      &request->expected_main_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&authorized->directory_identity, &request->directory_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&authorized->lease_identity, &request->lease_identity))
    return WYRELOG_E_POLICY;
  const WylFactArtifactMainTransitionEntryEvidence *stage
    = &authorized->entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  const WylFactArtifactMainTransitionEntryEvidence *main
    = &authorized->entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN];
  if ((stage->present
      && !wyl_fact_artifact_inventory_identity_equal (&stage->identity,
      &request->staged_main_identity))
      || (slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK
      && main->present
      && !wyl_fact_artifact_inventory_identity_equal (&main->identity,
      &request->staged_main_identity)))
    return WYRELOG_E_POLICY;
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  wyrelog_error_t rc = open_restore_witness (provider, provisioning_uuid,
          request, slot, &witness);
  if (rc != WYRELOG_E_OK)
    return rc;
  return execute_verified (provider, authorized, op, out_effect,
             out_durability, witness);
}
#ifdef __APPLE__

wyrelog_error_t
wyl_fact_artifact_transition_posix_execute_provisioned_with_evidence
  (WylFactArtifactTransitionPosix *provider,
    const gchar *provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *evidence,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactMainTransitionObservation *authorized,
    WylFactArtifactMainTransitionOp op,
    WylFactArtifactMainTransitionEffect *out_effect,
    WylFactArtifactMainTransitionDurabilityEvidence *out_durability)
{
  if (out_effect != NULL)
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  if (out_durability != NULL)
    *out_durability = (WylFactArtifactMainTransitionDurabilityEvidence) { 0 };
  if (provider == NULL || provisioning_uuid == NULL || evidence == NULL
      || request == NULL || request->operation_uuid == NULL
      || request->expected_main_absent || authorized == NULL
      || out_effect == NULL || out_durability == NULL)
    return WYRELOG_E_INVALID;
  /* The witness derives the rollback name from the request's operation and
   * the public execute from the provider's, so this bind makes them one. */
  wyl_id_t id = { 0 };
  if (wyl_id_parse (request->operation_uuid, &id) != WYRELOG_E_OK
      || memcmp (id.bytes, provider->operation_uuid,
      sizeof provider->operation_uuid) != 0)
    return WYRELOG_E_POLICY;
  /* The slot is where the expected main sits in the authorized observation;
   * a one-link object cannot be under both names, and the witness below
   * binds that name to the evidenced object. */
  const WylFactArtifactMainTransitionEntryEvidence *main
    = &authorized->entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN];
  const WylFactArtifactMainTransitionEntryEvidence *stage
    = &authorized->entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  const WylFactArtifactMainTransitionEntryEvidence *rollback
    = &authorized->entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK];
  gboolean ready = main->present
      && wyl_fact_artifact_inventory_identity_equal (&main->identity,
          &request->expected_main_identity);
  gboolean retained = !ready && rollback->present
      && wyl_fact_artifact_inventory_identity_equal (&rollback->identity,
          &request->expected_main_identity);
  const WylFactArtifactMainTransitionEntryEvidence *old
    = ready ? main : rollback;
  if (authorized->old_main_witness
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OLD_WITNESS_NONE
      || (!ready && !retained) || old->reparse || old->link_count != 1
      || old->owner_state
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || (retained && main->present
      && !wyl_fact_artifact_inventory_identity_equal (&main->identity,
      &request->staged_main_identity))
      || (stage->present
      && !wyl_fact_artifact_inventory_identity_equal (&stage->identity,
      &request->staged_main_identity))
      || !wyl_fact_artifact_inventory_identity_equal
        (&authorized->directory_identity, &request->directory_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&authorized->lease_identity, &request->lease_identity))
    return WYRELOG_E_POLICY;
  WylFactGraphProvisionedRestoreSlot slot = ready
      ? WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      : WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK;
  /* Each slot admits only the steps that can follow from it.  SYNC_STAGED
   * is in both: a transition admitted afresh after RETAIN, as each
   * restarted commit step's is, holds no durability and re-flushes the
   * stage first, which the evidence check above has bound to the request's
   * staged main.  FINALIZE is in neither list, as on POSIX, until the
   * provisioning record's cleanup is journaled. */
  gboolean allowed = op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED
      || (slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      ? op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETAIN
      : op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_ROLLBACK_FILE
      || op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_RETAIN_DIR
      || op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_PUBLISH
      || op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_PUBLISH_DIR
      || op == WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_ROLLBACK);
  if (!allowed)
    return WYRELOG_E_POLICY;
  /* The witness is reopened and revalidated against the evidence before the
   * public execute, which then revalidates authority and re-pins the source
   * by dev/ino, one link, mode and owner.  It stays open across that call:
   * its held descriptor keeps the old inode from being recycled, so a reused
   * inode cannot satisfy the re-pin of a step whose source is the old object
   * (RETAIN, SYNC_ROLLBACK_FILE, ROLLBACK).  For SYNC_STAGED, PUBLISH and the
   * directory flushes the witness covers the old object only at its
   * revalidation, the residual the ADR records. */
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  wyrelog_error_t rc =
      wyl_fact_graph_provisioned_restore_witness_open_with_evidence
        ((WylFactGraphDirectory *) provider->directory, provisioning_uuid,
          evidence, request->operation_uuid, &request->expected_main_identity,
          slot, &witness);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_fact_artifact_transition_posix_execute (provider, authorized, op,
             out_effect, out_durability);
}
#endif

wyrelog_error_t
wyl_fact_artifact_transition_posix_with_retired_stage_recovery
  (WylFactArtifactTransitionPosix *provider,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactRetiredStageRecoveryFunc callback, gpointer user_data)
{
  if (provider == NULL || request == NULL || lifecycle == NULL
      || callback == NULL || !request->resume_forbidden)
    return WYRELOG_E_INVALID;

  for (guint pass = 0; pass < 2; pass++) {
    g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
    WylFactArtifactMainTransitionObservation observation = { 0 };
    wyrelog_error_t rc = wyl_fact_artifact_transition_posix_capture
          (provider, lifecycle, &snapshot, &observation);
    if (rc != WYRELOG_E_OK)
      return rc;
    g_autoptr (WylFactArtifactMainTransition) transition = NULL;
    WylFactArtifactMainTransitionResult result = { 0 };
    rc = wyl_fact_artifact_main_transition_admit (request, snapshot,
            &observation, &result, &transition);
    if (rc != WYRELOG_E_OK)
      return rc;
    if (transition == NULL
        || result.refusal != WYL_FACT_ARTIFACT_MAIN_TRANSITION_REFUSAL_NONE
        || result.state != WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_ABANDONED
        || !result.terminal
        || observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE].present
        || observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK].present)
      return WYRELOG_E_POLICY;

    if (pass == 0) {
      rc = provider_revalidate_authority (provider);
      if (rc != WYRELOG_E_OK)
        return rc;
      if (posix_fault_take (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_RECOVER_RETIRE_SYNC_DIR)
          || wyl_fact_artifact_durability_sync_fd (provider->graph_fd)
          != WYL_FACT_ARTIFACT_DURABILITY_PROVEN)
        return WYRELOG_E_IO;
      if (transition_posix_recovery_post_sync_hook != NULL)
        transition_posix_recovery_post_sync_hook (provider->graph_fd,
            transition_posix_recovery_post_sync_data);
    }
  }
  return callback (user_data);
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_with_unbound_absence
  (WylFactArtifactTransitionPosix *provider,
    WylFactGraphProvisionedPair *pair,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactRetiredStageRecoveryFunc callback, gpointer user_data)
{
  if (provider == NULL || request == NULL || lifecycle == NULL
      || callback == NULL || request->operation_uuid == NULL
      || !lifecycle->sealed || lifecycle->main_binding_live
      || !request->resume_forbidden
      || (request->expected_main_absent ? pair != NULL : pair == NULL))
    return WYRELOG_E_INVALID;
  WylFactArtifactInventoryIdentity zero = { 0 };
  if (!wyl_fact_artifact_inventory_identity_equal
        (&request->staged_main_identity, &zero)
      || (request->expected_main_absent
      && !wyl_fact_artifact_inventory_identity_equal
        (&request->expected_main_identity, &zero)))
    return WYRELOG_E_INVALID;
  wyl_id_t id = { 0 };
  if (wyl_id_parse (request->operation_uuid, &id) != WYRELOG_E_OK
      || memcmp (id.bytes, provider->operation_uuid,
      sizeof provider->operation_uuid) != 0)
    return WYRELOG_E_POLICY;
  for (guint pass = 0; pass < 2; pass++) {
    wyrelog_error_t rc = WYRELOG_E_OK;
    if (pair != NULL)
      rc = wyl_fact_graph_provisioned_pair_revalidate_in_directory (pair,
              provider->directory);
    g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
    WylFactArtifactMainTransitionObservation observation = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_artifact_transition_posix_capture (provider, lifecycle,
              &snapshot, &observation);
    if (rc != WYRELOG_E_OK)
      return rc;
    const WylFactArtifactMainTransitionEntryEvidence *main
      = &observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN];
    if (!wyl_fact_artifact_inventory_identity_equal
          (&request->directory_identity, &observation.directory_identity)
        || !wyl_fact_artifact_inventory_identity_equal
          (&request->lease_identity, &observation.lease_identity)
        || wyl_fact_artifact_main_transition_inventory_refusal
          (snapshot, &observation)
        != WYL_FACT_ARTIFACT_MAIN_TRANSITION_REFUSAL_NONE
        || observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE].present
        || observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK].present)
      return WYRELOG_E_POLICY;
    if (request->expected_main_absent) {
      if (main->present)
        return WYRELOG_E_POLICY;
    } else {
#ifdef __APPLE__
      const guint expected_links = 1;
#else
      const guint expected_links = 2;
#endif
      if (!main->present || main->reparse
          || main->link_count != expected_links
          || main->owner_state
          != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
          || !wyl_fact_artifact_inventory_identity_equal
            (&main->identity, &request->expected_main_identity))
        return WYRELOG_E_POLICY;
    }
    if (pass == 0) {
      rc = provider_revalidate_authority (provider);
      if (rc != WYRELOG_E_OK)
        return rc;
      if (posix_fault_take
            (WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_RECOVER_RETIRE_SYNC_DIR)
          || wyl_fact_artifact_durability_sync_fd (provider->graph_fd)
          != WYL_FACT_ARTIFACT_DURABILITY_PROVEN)
        return WYRELOG_E_IO;
      if (transition_posix_recovery_post_sync_hook != NULL)
        transition_posix_recovery_post_sync_hook (provider->graph_fd,
            transition_posix_recovery_post_sync_data);
    }
  }
  return callback (user_data);
}

static wyrelog_error_t
capture_ready_provisioned_retire
  (WylFactArtifactTransitionPosix *provider,
    WylFactGraphProvisionedPair *pair,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactMainTransitionObservation *out_observation)
{
  wyrelog_error_t rc = wyl_fact_graph_provisioned_pair_revalidate_in_directory
        (pair, provider->directory);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autoptr (WylFactArtifactInventorySnapshot) snapshot = NULL;
  WylFactArtifactMainTransitionObservation observation = { 0 };
  rc = wyl_fact_artifact_transition_posix_capture (provider, lifecycle,
          &snapshot, &observation);
  if (rc != WYRELOG_E_OK)
    return rc;
  wyl_id_t id = { 0 };
  if (wyl_id_parse (request->operation_uuid, &id) != WYRELOG_E_OK
      || memcmp (id.bytes, provider->operation_uuid,
      sizeof provider->operation_uuid) != 0
      || !lifecycle->sealed || lifecycle->main_binding_live
      || request->expected_main_absent || !request->resume_forbidden
      || !wyl_fact_artifact_inventory_identity_equal
        (&request->directory_identity, &observation.directory_identity)
      || !wyl_fact_artifact_inventory_identity_equal
        (&request->lease_identity, &observation.lease_identity)
      || wyl_fact_artifact_main_transition_inventory_refusal
        (snapshot, &observation)
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_REFUSAL_NONE)
    return WYRELOG_E_POLICY;
  const WylFactArtifactMainTransitionEntryEvidence *main
    = &observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_MAIN];
  const WylFactArtifactMainTransitionEntryEvidence *stage
    = &observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE];
  const WylFactArtifactMainTransitionEntryEvidence *rollback
    = &observation.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_ROLLBACK];
  if (!main->present || main->reparse || main->link_count != 2
      || main->owner_state
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&main->identity,
      &request->expected_main_identity)
      || rollback->present
      || (stage->present
      && (stage->reparse || stage->link_count != 1
      || stage->owner_state
      != WYL_FACT_ARTIFACT_MAIN_TRANSITION_OWNER_CONFORMING
      || !wyl_fact_artifact_inventory_identity_equal (&stage->identity,
      &request->staged_main_identity))))
    return WYRELOG_E_POLICY;
  rc = wyl_fact_graph_provisioned_pair_revalidate_in_directory (pair,
          provider->directory);
  if (rc == WYRELOG_E_OK)
    *out_observation = observation;
  return rc;
}

wyrelog_error_t
wyl_fact_artifact_transition_posix_with_ready_provisioned_retire
  (WylFactArtifactTransitionPosix *provider,
    WylFactGraphProvisionedPair *pair,
    const WylFactArtifactMainTransitionRequest *request,
    const WylFactArtifactTransitionPosixLifecycle *lifecycle,
    WylFactArtifactRetiredStageRecoveryFunc callback, gpointer user_data,
    WylFactArtifactMainTransitionEffect *out_effect)
{
  if (out_effect != NULL)
    *out_effect = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  if (provider == NULL || pair == NULL || request == NULL
      || request->operation_uuid == NULL || lifecycle == NULL
      || callback == NULL || out_effect == NULL)
    return WYRELOG_E_INVALID;
  WylFactArtifactMainTransitionObservation before = { 0 };
  wyrelog_error_t rc = capture_ready_provisioned_retire (provider, pair,
          request, lifecycle, &before);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = provider_revalidate_authority (provider);
  if (rc == WYRELOG_E_OK)
    rc = execute_verify_authorization (provider, &before);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate_in_directory (pair,
            provider->directory);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactArtifactMainTransitionEffect effect
    = WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;
  rc = execute_delete_and_sync_dir (provider, provider->names.stage,
          &before.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE],
          1,
          WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETIRE_STAGE_VERIFY,
          WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETIRE_STAGE_UNLINK,
          WYL_FACT_ARTIFACT_TRANSITION_POSIX_TEST_FAULT_EXECUTE_RETIRE_STAGE_SYNC_DIR,
          &effect);
  *out_effect = effect;
  if (rc != WYRELOG_E_OK)
    return rc;
  if (effect != WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_APPLIED)
    return effect == WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_NOT_APPLIED
      ? WYRELOG_E_POLICY : WYRELOG_E_BUSY;
  if (transition_posix_recovery_post_sync_hook != NULL)
    transition_posix_recovery_post_sync_hook (provider->graph_fd,
        transition_posix_recovery_post_sync_data);
  WylFactArtifactMainTransitionObservation after = { 0 };
  rc = capture_ready_provisioned_retire (provider, pair, request,
          lifecycle, &after);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (after.entries[WYL_FACT_ARTIFACT_MAIN_TRANSITION_SLOT_STAGE].present)
    return WYRELOG_E_POLICY;
  return callback (user_data);
}
