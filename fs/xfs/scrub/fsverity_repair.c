// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */
#include "xfs_platform.h"
#include "xfs_fs.h"
#include "xfs_shared.h"
#include "xfs_format.h"
#include "xfs_trans_resv.h"
#include "xfs_mount.h"
#include "xfs_log_format.h"
#include "xfs_trans.h"
#include "xfs_inode.h"
#include "xfs_health.h"
#include "xfs_bmap.h"
#include "scrub/scrub.h"
#include "scrub/common.h"
#include "scrub/fsverity.h"
#include "scrub/health.h"
#include "scrub/repair.h"

#include <linux/pagemap.h>

/*
 * fsverity Metadata Repair
 * ========================
 *
 * XFS fsverity repair should not try to regenerate bad fsverity descriptor, so
 * repair removes the post-EOF metadata and clears the verity flag.  The usage
 * model for fsverity requires that any program that cares about verity state
 * call statx/getflags to check that the flag is set after opening the file, so
 * clearing the flag does not compromise that model.
 *
 * Repair clears only the ondisk flag.  fsverity assumes that S_VERITY is set
 * once and never cleared while the inode is in use, so leave the in-core flag
 * alone and mark the dentries dontcache so that the inode is evicted and
 * reloaded from disk soon after repair.
 *
 * Inode repair clears verity flags that cannot be valid, but it leaves the
 * orphaned metadata in place and marks the inode instead.  Repair removes that
 * metadata here, once the data fork is known to be intact.
 */

/* Will repair remove fsverity metadata from this file? */
static inline bool
xrep_fsverity_will_zap(
	struct xfs_scrub	*sc)
{
	struct xchk_fsverity	*fsv = sc->buf;

	if (fsv->state == XCHK_VERITY_BAD_DESC)
		return true;

	/*
	 * Test the ondisk flag, not IS_VERITY(), because the in-core flag is
	 * only cleared when the inode is evicted.
	 */
	if (sc->ip->i_diflags2 & XFS_DIFLAG2_VERITY)
		return false;

	return xchk_file_looks_zapped(sc, XFS_SICK_INO_FSVERITY_ZAPPED);
}

/* Drop the stale post-EOF metadata before repair frees those blocks. */
int
xrep_setup_fsverity(
	struct xfs_scrub	*sc)
{
	if (!xrep_fsverity_will_zap(sc))
		return 0;

	/* the lock would be unlocked by teardown */
	xchk_ilock(sc, XFS_MMAPLOCK_EXCL);
	truncate_inode_pages(VFS_I(sc->ip)->i_mapping, XFS_ISIZE(sc->ip));
	return 0;
}

static int
xrep_fsverity_clear_flag(
	struct xfs_scrub	*sc)
{
	sc->ip->i_diflags2 &= ~XFS_DIFLAG2_VERITY;

	/*
	 * Leave S_VERITY set: fsverity assumes that the flag is never cleared
	 * while the inode is in use.  The inode is reloaded from disk without
	 * the flag after it is evicted.
	 */
	d_mark_dontcache(VFS_I(sc->ip));

	xfs_trans_log_inode(sc->tp, sc->ip, XFS_ILOG_CORE);
	return xrep_roll_trans(sc);
}

int
xrep_fsverity(
	struct xfs_scrub	*sc)
{
	struct xchk_fsverity	*fsv = sc->buf;
	int			error;

	if (fsv->clear_dax) {
		xfs_trans_ijoin(sc->tp, sc->ip, 0);
		sc->ip->i_diflags2 &= ~XFS_DIFLAG2_DAX;
		xfs_trans_log_inode(sc->tp, sc->ip, XFS_ILOG_CORE);

		return xrep_roll_trans(sc);
	}

	if (!xrep_fsverity_will_zap(sc))
		return 0;

	/*
	 * We cannot find the metadata without a working data fork.  Fail and
	 * leave the health state alone so that a later repair can retry once
	 * the data fork has been fixed.
	 */
	if (xfs_inode_has_sickness(sc->ip, XFS_SICK_INO_BMBTD |
					   XFS_SICK_INO_BMBTD_ZAPPED))
		return -EFSCORRUPTED;

	xfs_trans_ijoin(sc->tp, sc->ip, 0);

	/*
	 * xfs_bunmapi_range() subtracts the freed blocks from i_nblocks and
	 * decrements if_nextents without validating either.  If the ondisk
	 * counters were understated, the decrements can underflow and the
	 * deferred rolls can commit the bad values.  Recompute the counters
	 * from the forks before unmapping anything.
	 */
	error = xrep_inode_blockcounts(sc);
	if (error)
		return error;
	xfs_trans_log_inode(sc->tp, sc->ip, XFS_ILOG_CORE);

	/*
	 * Start the unmap at EOF instead of rounding up to the next realtime
	 * extent boundary: __xfs_bunmapi() splits the tail realtime extent and
	 * converts the part beyond EOF to unwritten, so leftover Merkle tree
	 * blocks read back as zeroes and a later eofblocks scan can free them.
	 * The scrub transaction reserved blocks for that split.
	 */
	error = xfs_bunmapi_range(&sc->tp, sc->ip, 0,
			XFS_B_TO_FSB(sc->mp, XFS_ISIZE(sc->ip)),
			XFS_MAX_FILEOFF);
	if (error)
		return error;

	/* Inode repair already cleared the flag on an orphaned tree. */
	if (fsv->state != XCHK_VERITY_BAD_DESC) {
		if (sc->ip->i_diflags2 & XFS_DIFLAG2_DAX)
			d_mark_dontcache(VFS_I(sc->ip));
		return 0;
	}
	return xrep_fsverity_clear_flag(sc);
}
