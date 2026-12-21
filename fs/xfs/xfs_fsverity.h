// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */
#ifndef __XFS_FSVERITY_H__
#define __XFS_FSVERITY_H__

#include "xfs_platform.h"
#include <linux/iomap.h>
#include <linux/fsverity.h>
#include <linux/workqueue.h>

#ifdef CONFIG_FS_VERITY
extern const struct fsverity_operations xfs_fsverity_ops;
int xfs_fsverity_init(void);
void xfs_fsverity_exit(void);
bool xfs_fsverity_is_file_data(const struct xfs_inode *ip, loff_t offset);
const struct iomap_read_ops *xfs_fsverity_read_ops(
		const struct xfs_inode *ip, loff_t pos);
#else
static inline int xfs_fsverity_init(void)
{
	return 0;
}
static inline void xfs_fsverity_exit(void)
{
}
static inline bool xfs_fsverity_is_file_data(const struct xfs_inode *ip,
					    loff_t offset)
{
	return false;
}
static inline const struct iomap_read_ops *
xfs_fsverity_read_ops(const struct xfs_inode *ip, loff_t pos)
{
	return NULL;
}
#endif	/* CONFIG_FS_VERITY */

struct xfs_fsverity_ioend {
	struct work_struct	work;
	struct iomap_ioend	ioend;
};

static inline struct xfs_fsverity_ioend *
xfs_fsverity_ioend_from_ioend(struct iomap_ioend *ioend)
{
	return container_of(ioend, struct xfs_fsverity_ioend, ioend);
}

loff_t xfs_fsverity_metadata_offset(const struct xfs_inode *ip);
bool xfs_fsverity_is_metadata(struct xfs_inode *ip, loff_t offset);

#endif	/* __XFS_FSVERITY_H__ */
