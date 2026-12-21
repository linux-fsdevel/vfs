// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2005-2006 Silicon Graphics, Inc.
 * All Rights Reserved.
 */
#ifndef __XFS_AOPS_H__
#define __XFS_AOPS_H__

struct iomap_iter;
struct iomap_read_folio_ctx;

extern const struct address_space_operations xfs_address_space_operations;
extern const struct address_space_operations xfs_dax_aops;

int xfs_setfilesize(struct xfs_inode *ip, xfs_off_t offset, size_t size);
void xfs_bio_submit_read(const struct iomap_iter *iter,
		struct iomap_read_folio_ctx *ctx);

#endif /* __XFS_AOPS_H__ */
