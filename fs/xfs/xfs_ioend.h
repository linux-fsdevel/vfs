/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __XFS_IOEND_H
#define __XFS_IOEND_H

#include "xfs_platform.h"
#include "xfs_shared.h"
#include "xfs_format.h"
#include "xfs_inode.h"
#include "xfs_fsverity.h"

#include <linux/fsverity.h>

/*
 * Fast and loose check if this write could update the on-disk inode size.
 */
static inline bool xfs_ioend_is_append(
	struct iomap_ioend	*ioend)
{
	struct xfs_inode	*ip = XFS_I(ioend->io_inode);

	if (IS_ENABLED(CONFIG_FS_VERITY) &&
	    xfs_fsverity_is_metadata(ip, ioend->io_offset))
		return false;

	return ioend->io_offset + ioend->io_size > ip->i_disk_size;
}

void xfs_end_bio(struct bio *bio);
void xfs_ioend_submit_read(struct inode *inode, struct bio *bio,
		loff_t file_offset, u16 ioend_flags, struct fsverity_info *vi);

#endif /* __XFS_IOEND_H */
