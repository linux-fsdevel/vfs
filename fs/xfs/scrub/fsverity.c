// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */
#include "xfs_platform.h"
#include "xfs_fs.h"
#include "xfs_shared.h"
#include "xfs_format.h"
#include "xfs_trans_resv.h"
#include "xfs_trans_space.h"
#include "xfs_mount.h"
#include "xfs_log_format.h"
#include "xfs_trans.h"
#include "xfs_inode.h"
#include "xfs_bmap_btree.h"
#include "xfs_health.h"
#include "scrub/scrub.h"
#include "scrub/common.h"
#include "scrub/fsverity.h"
#include "scrub/health.h"
#include "scrub/repair.h"

#include <linux/fsverity.h>

/*
 * If the inode has the ondisk verity flag set on it, read the verity info and
 * record in the scrub buffer whether activation failed and why.
 *
 * - ENODATA: the data fork was read successfully, but nothing is mapped past
 *   EOF
 * - EFSCORRUPTED: the data fork mappings could not be loaded
 * - EINVAL, EMSGSIZE, ERANGE, EBADMSG: the descriptor was read and is
 *   invalid. EBADMSG is also EFSBADCRC for a bad bmbt block checksum, so the
 *   sickness check below catches that case.
 * - EFBIG, EOPNOTSUPP, EPERM, ENOKEY, EKEYREJECTED, EKEYEXPIRED,
 *   EKEYREVOKED, ENOPKG: this kernel cannot handle the file (too large for
 *   the page size or 32-bit page cache, unsupported block size) or the
 *   signature policy or keyring rejects it.
 *
 * If the data fork is damaged, we cannot tell if the verity metadata is bad,
 * and we must not disable fsverity because the post-EOF Merkle tree could not
 * be freed.  Repair drops the page cache for those blocks before it frees
 * them.
 *
 * Callers must hold the IOLOCK and must not hold the ILOCK or a transaction.
 */
static int
xchk_fsverity_activate(
	struct xfs_scrub	*sc)
{
	struct xchk_fsverity	*fsv = sc->buf;
	struct inode		*inode = VFS_I(sc->ip);
	int			error;

	fsv->state = XCHK_VERITY_OK;

	/*
	 * Use the ondisk flag instead of IS_VERITY() because repair clears the
	 * ondisk flag but leaves S_VERITY set until the inode is evicted.
	 */
	if (!(sc->ip->i_diflags2 & XFS_DIFLAG2_VERITY))
		return 0;

	/*
	 * Kernels built without fs-verity can only mount verity filesystems
	 * readonly and cannot validate the verity metadata.
	 */
	if (!IS_ENABLED(CONFIG_FS_VERITY)) {
		fsv->state = XCHK_VERITY_UNCHECKED;
		return 0;
	}

	error = fsverity_ensure_verity_info(inode);
	switch (error) {
	case 0:
		/* fsverity is active */
		return 0;
	case -EFSCORRUPTED:
		fsv->state = XCHK_VERITY_BAD_FORK;
		return 0;
	case -EFBIG:
	case -EOPNOTSUPP:
	case -EPERM:
	case -ENOKEY:
	case -EKEYREJECTED:
	case -EKEYEXPIRED:
	case -EKEYREVOKED:
	case -ENOPKG:
		fsv->state = XCHK_VERITY_UNCHECKED;
		return 0;
	case -ENODATA:
	case -EINVAL:
	case -EMSGSIZE:
	case -ERANGE:
	case -EBADMSG:
		if (xfs_inode_has_sickness(sc->ip, XFS_SICK_INO_BMBTD |
						   XFS_SICK_INO_BMBTD_ZAPPED)) {
			fsv->state = XCHK_VERITY_BAD_FORK;
		} else {
			fsv->state = XCHK_VERITY_BAD_DESC;
		}
		return 0;
	default:
		/* runtime errors */
		return error;
	}
}

/* Set us up to scrub fsverity metadata. */
int
xchk_setup_fsverity(
	struct xfs_scrub	*sc)
{
	unsigned int		resblks = 0;
	int			error;

	error = xchk_iget_for_scrubbing(sc);
	if (error)
		return error;

	/* The dinode verifier only allows verity on regular user files. */
	if (!S_ISREG(VFS_I(sc->ip)->i_mode) || xfs_is_internal_inode(sc->ip))
		return -ENOENT;

	sc->buf = kzalloc_obj(struct xchk_fsverity, XCHK_GFP_FLAGS);
	if (!sc->buf)
		return -ENOMEM;

	xchk_ilock(sc, XFS_IOLOCK_EXCL);

	error = xchk_fsverity_activate(sc);
	if (error)
		return error;

	/*
	 * Unmapping the Merkle tree can split the tail written realtime
	 * extent and convert the part beyond EOF to unwritten, which can grow
	 * the bmbt.  Reserve blocks for that split, like xfs_setattr_size()
	 * does for truncate.  xchk_trans_alloc() ignores this unless we are
	 * repairing.
	 */
	if (xfs_inode_has_bigrtalloc(sc->ip))
		resblks = XFS_DIOSTRAT_SPACE_RES(sc->mp, 0);

	/*
	 * Repair will free the Merkle tree, so invalidate those pages first or
	 * they would sit over a hole
	 */
	if (xchk_could_repair(sc)) {
		error = xrep_setup_fsverity(sc);
		if (error)
			return error;
	}

	error = xchk_trans_alloc(sc, resblks);
	if (error)
		return error;

	error = xchk_ino_dqattach(sc);
	if (error)
		return error;

	xchk_ilock(sc, XFS_ILOCK_EXCL);
	return 0;
}

/* fsverity metadata. */
int
xchk_fsverity(
	struct xfs_scrub	*sc)
{
	struct xchk_fsverity	*fsv = sc->buf;

	switch (fsv->state) {
	case XCHK_VERITY_BAD_DESC:
		xchk_ino_set_corrupt(sc, I_INO(sc->ip));
		return 0;
	case XCHK_VERITY_BAD_FORK:
		/*
		 * The data fork is damaged, so we cannot judge the verity
		 * metadata.  Leave the health state alone; userspace has to
		 * check this file again after the data fork is repaired.
		 */
		sc->sm->sm_flags |= XFS_SCRUB_OFLAG_XFAIL;
		xchk_set_incomplete(sc);
		return 0;
	case XCHK_VERITY_UNCHECKED:
		/*
		 * This kernel cannot validate the verity metadata, so it must
		 * not be recorded as healthy.
		 */
		xchk_ino_set_warning(sc, I_INO(sc->ip));
		xchk_set_incomplete(sc);
		return 0;
	case XCHK_VERITY_OK:
		break;
	}

	/*
	 * Verity and DAX don't mix. Only clear DAX after we have
	 * successfully activated verity, otherwise DAX wins
	 */
	if (fsv->state == XCHK_VERITY_OK &&
	    (sc->ip->i_diflags2 & XFS_DIFLAG2_VERITY) &&
	    (sc->ip->i_diflags2 & XFS_DIFLAG2_DAX)) {
		fsv->clear_dax = true;
		xchk_ino_set_corrupt(sc, I_INO(sc->ip));
		return 0;
	}

	/*
	 * If inode repair cleared the verity flag, the Merkle
	 * tree and descriptor may still be mapped past EOF.
	 */
	if (!(sc->ip->i_diflags2 & XFS_DIFLAG2_VERITY)) {
		if (xchk_file_looks_zapped(sc, XFS_SICK_INO_FSVERITY_ZAPPED)) {
			if (xfs_inode_has_sickness(sc->ip, XFS_SICK_INO_BMBTD |
						   XFS_SICK_INO_BMBTD_ZAPPED) ||
			    xfs_iread_extents(sc->tp, sc->ip, XFS_DATA_FORK)) {
				/*
				 * We cannot find the orphaned metadata until
				 * the data fork is repaired.
				 */
				sc->sm->sm_flags |= XFS_SCRUB_OFLAG_XFAIL;
				xchk_set_incomplete(sc);
				return 0;
			}
			xchk_ino_set_corrupt(sc, I_INO(sc->ip));
			return 0;
		}

		/*
		 * Not verity: report clean after a repair removed the
		 * metadata, or to clear a stale health flag.
		 */
		if (!(sc->flags & XREP_ALREADY_FIXED) &&
		    !xfs_inode_has_sickness(sc->ip, XFS_SICK_INO_FSVERITY))
			return -ENOENT;
	}

	/* There is no orphaned fsverity metadata left to remove. */
	xchk_mark_healthy_if_clean(sc, XFS_SICK_INO_FSVERITY_ZAPPED);
	return 0;
}
