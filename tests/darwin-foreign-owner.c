/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "darwin-foreign-owner.h"

#include <sys/stat.h>
#include <unistd.h>

/* dyld applies these tuples to every image but this one, so the calls
 * below reach the real functions. */
typedef struct
{
  const void *replacement;
  const void *original;
} ForeignOwnerInterpose;

#define FOREIGN_OWNER_INTERPOSE(replacement, original) \
  __attribute__ ((used)) static const ForeignOwnerInterpose \
  interpose_ ## original \
  __attribute__ ((section ("__DATA,__interpose"))) = { \
    (const void *) (gsize) & replacement, \
    (const void *) (gsize) & original, \
  }

/* The inode is written before the flag is set and after it is cleared, and
 * the flag is atomic, so a stat racing an arm or a disarm sees either no
 * arm or a whole one. */
static gint armed;
static guint64 armed_device;
static guint64 armed_inode;

void
wyl_test_foreign_owner_arm (guint64 device, guint64 inode)
{
  g_atomic_int_set (&armed, FALSE);
  armed_device = device;
  armed_inode = inode;
  g_atomic_int_set (&armed, TRUE);
}

void
wyl_test_foreign_owner_disarm (void)
{
  g_atomic_int_set (&armed, FALSE);
  armed_device = 0;
  armed_inode = 0;
}

static int
foreign_owner_mark (int rc, struct stat *status)
{
  if (rc == 0 && g_atomic_int_get (&armed) && status != NULL
      && (guint64) status->st_dev == armed_device
      && (guint64) status->st_ino == armed_inode)
    status->st_uid = geteuid () + 1;
  return rc;
}

static int
foreign_owner_fstat (int fd, struct stat *status)
{
  return foreign_owner_mark (fstat (fd, status), status);
}

static int
foreign_owner_fstatat (int fd, const char *path, struct stat *status,
    int flags)
{
  return foreign_owner_mark (fstatat (fd, path, status, flags), status);
}

static int
foreign_owner_stat (const char *path, struct stat *status)
{
  return foreign_owner_mark (stat (path, status), status);
}

static int
foreign_owner_lstat (const char *path, struct stat *status)
{
  return foreign_owner_mark (lstat (path, status), status);
}

FOREIGN_OWNER_INTERPOSE (foreign_owner_fstat, fstat);
FOREIGN_OWNER_INTERPOSE (foreign_owner_fstatat, fstatat);
FOREIGN_OWNER_INTERPOSE (foreign_owner_stat, stat);
FOREIGN_OWNER_INTERPOSE (foreign_owner_lstat, lstat);
