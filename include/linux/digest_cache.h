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

/**
 * enum digest_cache_types - Type of digest in a digest cache
 * @DIGEST_CACHE_TYPE_CONTENT: Digest of the file content
 * @DIGEST_CACHE_TYPE_FSVERITY: fsverity file digest
 * @DIGEST_CACHE_TYPE__LAST: Last element
 *
 * This enumerator contains the type of digests stored in a digest cache.
 */
enum digest_cache_types {
	DIGEST_CACHE_TYPE_CONTENT,
	DIGEST_CACHE_TYPE_FSVERITY,
	DIGEST_CACHE_TYPE__LAST
};

#ifdef CONFIG_INTEGRITY_DIGEST_CACHE
/* Debug API */
struct digest_cache *digest_cache_get(struct file *file_user);
void digest_cache_put(struct digest_cache *digest_cache);
int digest_cache_lookup_digest_noretry(struct file *file_user,
				       struct digest_cache *digest_cache,
				       const u8 *digest, enum hash_algo algo,
				       enum digest_cache_types type,
				       u64 *digest_cache_serial);

/* Client API */
bool digest_cache_managed_file(struct file *file);
u64 digest_cache_lookup_digest(struct file *file_user, const u8 *digest,
			       enum hash_algo algo,
			       enum digest_cache_types type);

/* Parser API */
int digest_cache_htable_init(struct digest_cache *digest_cache,
			     u64 num_digests, enum hash_algo algo,
			     enum digest_cache_types type);
int digest_cache_htable_add(struct digest_cache *digest_cache, const u8 *digest,
			    enum hash_algo algo, enum digest_cache_types type);
struct digest_cache *
digest_cache_htable_lookup(struct file *file_user,
			   struct digest_cache *digest_cache,
			   const u8 *digest, enum hash_algo algo,
			   enum digest_cache_types type);

#else

static inline struct digest_cache *digest_cache_get(struct file *file_user)
{
	return NULL;
}

static inline void digest_cache_put(struct digest_cache *digest_cache)
{
}

static inline int
digest_cache_lookup_digest_noretry(struct file *file_user,
				   struct digest_cache *digest_cache,
				   const u8 *digest, enum hash_algo algo,
				   enum digest_cache_types type,
				   u64 *digest_cache_serial)
{
	return -EOPNOTSUPP;
}

static inline bool digest_cache_managed_file(struct file *file)
{
	return false;
}

static inline u64 digest_cache_lookup_digest(struct file *file_user,
					     const u8 *digest,
					     enum hash_algo algo,
					     enum digest_cache_types type)
{
	return 0;
}

static inline int digest_cache_htable_init(struct digest_cache *digest_cache,
					   u64 num_digests, enum hash_algo algo,
					   enum digest_cache_types type)
{
	return -EOPNOTSUPP;
}

static inline int digest_cache_htable_add(struct digest_cache *digest_cache,
					  const u8 *digest, enum hash_algo algo,
					  enum digest_cache_types type)
{
	return -EOPNOTSUPP;
}

static inline struct digest_cache *
digest_cache_htable_lookup(struct file *file_user,
			   struct digest_cache *digest_cache, const u8 *digest,
			   enum hash_algo algo, enum digest_cache_types type)
{
	return NULL;
}

#endif /* CONFIG_INTEGRITY_DIGEST_CACHE */
#endif /* _LINUX_DIGEST_CACHE_H */
