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

#define PARSER_MAX_NAME_LENGTH 64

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

/**
 * typedef parser_func - Function to parse digest lists
 * @digest_cache: Digest cache digests are added to
 * @data: Digest list data
 * @data_len: Length of @data
 *
 * Define a function type to parse digest lists.
 */
typedef int (*parser_func)(struct digest_cache *digest_cache, const u8 *data,
			   size_t data_len);

/**
 * struct digest_list_parser - Structure to parse digest lists
 * @list: Linked list
 * @owner: Kernel module owning the parser
 * @name: Parser name (must match the format in the digest list file name)
 * @func: Function pointer for parsing
 *
 * This structure stores a function pointer to parse a digest list.
 */
struct digest_list_parser {
	struct list_head list;
	struct module *owner;
	const char *name;
	parser_func func;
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
bool digest_cache_lookup_revalidate(struct file *file_user,
				    enum hash_algo algo,
				    enum digest_cache_types type,
				    u64 digest_cache_serial, bool check_path);
int digest_cache_verif_set(struct file *file, const char *verif_id,
			   const void *data, size_t data_len, gfp_t flags);
ssize_t digest_cache_verif_read(u64 digest_cache_serial, const char *verif_id,
				void *buf, size_t buf_len, loff_t offset);
void digest_cache_reset_all(void);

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
int digest_cache_register_parser(struct digest_list_parser *parser);
void digest_cache_unregister_parser(struct digest_list_parser *parser);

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

static inline bool digest_cache_lookup_revalidate(struct file *file_user,
						  enum hash_algo algo,
						  enum digest_cache_types type,
						  u64 digest_cache_serial,
						  bool check_path)
{
	return true;
}

static inline int digest_cache_verif_set(struct file *file,
					 const char *verif_id, const void *data,
					 size_t data_len, gfp_t flags)
{
	return -EOPNOTSUPP;
}

static inline ssize_t digest_cache_verif_read(u64 digest_cache_serial,
					      const char *verif_id, void *buf,
					      size_t buf_len, loff_t offset)
{
	return -EOPNOTSUPP;
}

static inline void digest_cache_reset_all(void)
{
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

static inline int
digest_cache_register_parser(struct digest_list_parser *parser)
{
	return -EOPNOTSUPP;
}

static inline void
digest_cache_unregister_parser(struct digest_list_parser *parser)
{
}

#endif /* CONFIG_INTEGRITY_DIGEST_CACHE */
#endif /* _LINUX_DIGEST_CACHE_H */
