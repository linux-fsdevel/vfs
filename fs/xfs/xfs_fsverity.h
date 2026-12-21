// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */
#ifndef __XFS_FSVERITY_H__
#define __XFS_FSVERITY_H__

#include "xfs_platform.h"
#include <linux/fsverity.h>

loff_t xfs_fsverity_metadata_offset(const struct xfs_inode *ip);
bool xfs_fsverity_is_metadata(struct xfs_inode *ip, loff_t offset);

#endif	/* __XFS_FSVERITY_H__ */
