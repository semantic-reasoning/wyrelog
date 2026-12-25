/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* #1303: a macOS test dylib that interposes fstat, fstatat, stat and lstat
 * through __DATA,__interpose.  While armed, a successful call that reports
 * the inode DEVICE/INODE reports st_uid as geteuid () + 1, so an owner
 * check sees a foreign owner without privileges; every other result is
 * unchanged.  The limit: the owner is simulated at the syscall boundary,
 * and only through those four symbols.  Owner data read any other way, for
 * example getattrlist with ATTR_CMN_OWNERID, is not simulated. */
void wyl_test_foreign_owner_arm (guint64 device, guint64 inode);
void wyl_test_foreign_owner_disarm (void);

G_END_DECLS
