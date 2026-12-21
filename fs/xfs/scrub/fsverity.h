/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */
#ifndef __XFS_SCRUB_FSVERITY_H__
#define __XFS_SCRUB_FSVERITY_H__

/* fsverity state on inode */
enum xchk_verity_state {
	XCHK_VERITY_OK,		/* not a verity file, or activation worked */
	XCHK_VERITY_BAD_DESC,	/* verity metadata is bad or missing */
	XCHK_VERITY_BAD_FORK,	/* data fork is damaged, can't judge verity */
	XCHK_VERITY_UNCHECKED,	/* this kernel can't validate verity metadata */
};

/* fsverity activation state shared between the scrub and repair functions. */
struct xchk_fsverity {
	enum xchk_verity_state	state;
	bool			clear_dax;
};

#endif /* __XFS_SCRUB_FSVERITY_H__ */
