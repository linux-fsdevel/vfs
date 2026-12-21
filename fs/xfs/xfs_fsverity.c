// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */
#include "xfs_platform.h"
#include "xfs_fs.h"
#include "xfs_shared.h"
#include "xfs_format.h"
#include "xfs_log_format.h"
#include "xfs_trans_resv.h"
#include "xfs_mount.h"
#include "xfs_inode.h"
#include "xfs_fsverity.h"
#include <linux/fsverity.h>
#include <linux/iomap.h>

/*
 * fsverity data reads get their own bio_set instead of sharing
 * iomap_ioend_bioset.  Their bios (and the ioend containing them) stay
 * allocated until verification finishes on the fsverity workqueue, which
 * itself can issue metadata reads through the same iomap read path.  Sharing
 * the bio_set could exhaust its mempool and deadlock.
 */
static struct bio_set xfs_fsverity_bioset;

#define XFS_FSVERITY_BIOSET_MIN	(4 * (PAGE_SIZE / SECTOR_SIZE))

static const struct iomap_read_ops xfs_fsverity_iomap_read_ops = {
	.read_folio_range	= iomap_bio_read_folio_range,
	.submit_read		= xfs_bio_submit_read,
	.bio_set		= &xfs_fsverity_bioset,
};

int
xfs_fsverity_init(void)
{
	return bioset_init(&xfs_fsverity_bioset, XFS_FSVERITY_BIOSET_MIN,
			offsetof(struct xfs_fsverity_ioend, ioend.io_bio),
			BIOSET_NEED_BVECS);
}

void
xfs_fsverity_exit(void)
{
	bioset_exit(&xfs_fsverity_bioset);
}

bool
xfs_fsverity_is_file_data(
	const struct xfs_inode	*ip,
	loff_t			offset)
{
	return fsverity_active(VFS_IC(ip)) &&
			offset < xfs_fsverity_metadata_offset(ip);
}

const struct iomap_read_ops *
xfs_fsverity_read_ops(
	const struct xfs_inode	*ip,
	loff_t			pos)
{
	if (!xfs_fsverity_is_file_data(ip, pos))
		return NULL;
	return &xfs_fsverity_iomap_read_ops;
}

loff_t
xfs_fsverity_metadata_offset(
	const struct xfs_inode	*ip)
{
	return round_up(i_size_read(VFS_IC(ip)), XFS_FSVERITY_START_ALIGN);
}

bool
xfs_fsverity_is_metadata(
	struct xfs_inode	*ip,
	loff_t			offset)
{
	struct inode		*inode = VFS_I(ip);

	if (!(fsverity_active(inode) || fsverity_is_building(inode)))
		return false;

	if (offset < xfs_fsverity_metadata_offset(ip))
		return false;

	return true;
}
