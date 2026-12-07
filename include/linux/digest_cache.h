/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Public API of the Integrity Digest Cache.
 */

#ifndef _LINUX_DIGEST_CACHE_H
#define _LINUX_DIGEST_CACHE_H

#include <linux/fs.h>
#include <crypto/hash_info.h>

struct digest_cache;

#ifdef CONFIG_INTEGRITY_DIGEST_CACHE
/* Debug API */
struct digest_cache *digest_cache_get(struct file *file_user);
void digest_cache_put(struct digest_cache *digest_cache);

/* Client API */
bool digest_cache_managed_file(struct file *file);

#else

static inline struct digest_cache *digest_cache_get(struct file *file_user)
{
	return NULL;
}

static inline void digest_cache_put(struct digest_cache *digest_cache)
{
}

static inline bool digest_cache_managed_file(struct file *file)
{
	return false;
}

#endif /* CONFIG_INTEGRITY_DIGEST_CACHE */
#endif /* _LINUX_DIGEST_CACHE_H */
