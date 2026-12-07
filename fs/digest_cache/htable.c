// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement hash table operations for the digest cache.
 */

#define pr_fmt(fmt) "digest_cache: "fmt

#include "internal.h"

#define HASH_KEY_BYTES 2

const char * const digest_cache_types_str[DIGEST_CACHE_TYPE__LAST] = {
	[DIGEST_CACHE_TYPE_CONTENT] = "content",
	[DIGEST_CACHE_TYPE_FSVERITY] = "fsverity",
};

/**
 * digest_cache_hash_key - Compute hash key
 * @digest: Digest
 * @num_slots: Number of slots in the hash table
 *
 * This function computes a hash key based on the first two bytes of the
 * digest and the number of slots of the hash table. The HASH_KEY_BYTES define
 * must be updated if this changes.
 *
 * Return: Hash key.
 */
static unsigned int digest_cache_hash_key(const u8 *digest, u32 num_slots)
{
	/* Same as ima_hash_key() but parametrized. */
	return (digest[0] | (digest[1] << BITS_PER_BYTE)) % num_slots;
}

/**
 * lookup_htable - Lookup a hash table
 * @digest_cache: Digest cache
 * @algo: Algorithm of the desired hash table
 * @type: Digest type
 *
 * This function searches the hash table for a given algorithm and digest type
 * in the digest cache.
 *
 * Return: A hash table if found, NULL otherwise.
 */
static struct digest_cache_htable *
lookup_htable(struct digest_cache *digest_cache, enum hash_algo algo,
	      enum digest_cache_types type)
{
	struct digest_cache_htable *h;

	list_for_each_entry(h, &digest_cache->htables, next)
		if (h->algo == algo && h->type == type)
			return h;

	return NULL;
}

/**
 * digest_cache_htable_init - Allocate and initialize the hash table
 * @digest_cache: Digest cache
 * @num_digests: Number of digests to add to the hash table
 * @algo: Algorithm of the digests
 * @type: Digest type
 *
 * This function allocates and initializes the hash table for a given algorithm
 * and digest type. The number of slots depends on the number of digests to add
 * to the digest cache, and the constant CONFIG_DIGEST_CACHE_HTABLE_DEPTH
 * stating the desired average depth of the collision list.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_htable_init(struct digest_cache *digest_cache, u64 num_digests,
			     enum hash_algo algo, enum digest_cache_types type)
{
	struct digest_cache_htable *h;
	u32 i;

	if (num_digests == 0)
		return -EINVAL;

	if (algo >= HASH_ALGO__LAST || type >= DIGEST_CACHE_TYPE__LAST)
		return -EINVAL;

	h = lookup_htable(digest_cache, algo, type);
	if (h) {
		pr_debug("Hash table for algorithm %s and type %s already exists for digest cache %s:%llu\n",
			 hash_algo_name[algo], digest_cache_types_str[type],
			 digest_cache->path_str, digest_cache->serial);
		return 0;
	}

	h = kmalloc_obj(*h);
	if (!h)
		return -ENOMEM;

	h->num_slots = min_t(u64,
			     DIV_ROUND_UP_ULL(num_digests,
					      CONFIG_DIGEST_CACHE_HTABLE_DEPTH),
			     BIT(HASH_KEY_BYTES * BITS_PER_BYTE));
	h->slots = kvmalloc_array(h->num_slots, sizeof(*h->slots), GFP_KERNEL);
	if (!h->slots) {
		kfree(h);
		return -ENOMEM;
	}

	for (i = 0; i < h->num_slots; i++)
		INIT_HLIST_HEAD(&h->slots[i]);

	h->num_digests = 0;
	h->algo = algo;
	h->type = type;

	list_add_tail(&h->next, &digest_cache->htables);

	pr_debug("Initialized hash table for digest cache %s:%llu, digests: %llu, slots: %u, algo: %s, type: %s\n",
		 digest_cache->path_str, digest_cache->serial, num_digests,
		 h->num_slots, hash_algo_name[algo],
		 digest_cache_types_str[type]);
	return 0;
}
EXPORT_SYMBOL_GPL(digest_cache_htable_init);

/**
 * _digest_cache_htable_add - Add a digest entry to the digest cache
 * @digest_cache: Digest cache
 * @h: Hash table the digest entry is added to
 * @entry: Digest entry
 *
 * This function adds a digest entry to the digest cache.
 */
static void _digest_cache_htable_add(struct digest_cache *digest_cache,
				     struct digest_cache_htable *h,
				     struct digest_cache_entry *entry)
{
	unsigned int key;

	key = digest_cache_hash_key(entry->digest, h->num_slots);
	hlist_add_head(&entry->hnext, &h->slots[key]);
	h->num_digests++;
	pr_debug("Added digest %s:%*phN of type %s to digest cache %s:%llu, num of %s %s digests: %llu\n",
		 hash_algo_name[h->algo], hash_digest_size[h->algo],
		 entry->digest, digest_cache_types_str[h->type],
		 digest_cache->path_str, digest_cache->serial,
		 hash_algo_name[h->algo], digest_cache_types_str[h->type],
		 h->num_digests);
}

/**
 * digest_cache_htable_add - Add a new digest to the digest cache
 * @digest_cache: Digest cache
 * @digest: Digest to add
 * @algo: Algorithm of the digest
 * @type: Digest type
 *
 * This function adds a digest extracted from a digest list to the digest cache.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_htable_add(struct digest_cache *digest_cache, const u8 *digest,
			    enum hash_algo algo, enum digest_cache_types type)
{
	struct digest_cache_entry *entry;
	struct digest_cache_htable *h;
	int digest_len;

	if (algo >= HASH_ALGO__LAST || type >= DIGEST_CACHE_TYPE__LAST)
		return -EINVAL;

	h = lookup_htable(digest_cache, algo, type);
	if (!h) {
		pr_debug("No hash table for algorithm %s and type %s was found in digest cache %s:%llu, please initialize one\n",
			 hash_algo_name[algo], digest_cache_types_str[type],
			 digest_cache->path_str, digest_cache->serial);
		return -ENOENT;
	}

	digest_len = hash_digest_size[algo];

	entry = kmalloc(struct_size(entry, digest, digest_len), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	memcpy(entry->digest, digest, digest_len);

	_digest_cache_htable_add(digest_cache, h, entry);
	return 0;
}
EXPORT_SYMBOL_GPL(digest_cache_htable_add);

/**
 * digest_cache_htable_lookup - Search a digest in the digest cache
 * @file_user: File descriptor of the inode whose digest is looked up
 * @digest_cache: Digest cache
 * @digest: Digest to search
 * @algo: Algorithm of the digest to search
 * @type: Digest type
 *
 * This function searches the passed digest, algorithm and digest type in the
 * digest cache.
 *
 * Return: The passed digest cache if the digest is found, NULL if not,
 *	   or the -EAGAIN error pointer if a digest cache reset occurred.
 */
struct digest_cache *
digest_cache_htable_lookup(struct file *file_user,
			   struct digest_cache *digest_cache, const u8 *digest,
			   enum hash_algo algo, enum digest_cache_types type)
{
	struct dentry *dentry_user = file_dentry(file_user);
	struct digest_cache_entry *entry;
	struct digest_cache_htable *h;
	unsigned int key;
	int digest_len;
	int search_depth = 0;

	if (algo >= HASH_ALGO__LAST || type >= DIGEST_CACHE_TYPE__LAST)
		return NULL;

	if (digest_cache_check_reset(digest_cache, false)) {
		pr_debug("Returning ERR_PTR(-EAGAIN) for %s\n",
			 digest_cache->path_str);
		return ERR_PTR(-EAGAIN);
	}

	digest_len = hash_digest_size[algo];

	h = lookup_htable(digest_cache, algo, type);
	if (!h)
		goto out;

	key = digest_cache_hash_key(digest, h->num_slots);

	hlist_for_each_entry(entry, &h->slots[key], hnext) {
		if (!memcmp(entry->digest, digest, digest_len)) {
			pr_debug("Cache hit at depth %d for file %pd, digest %s:%*phN of type %s in digest cache %s:%llu\n",
				 search_depth, dentry_user,
				 hash_algo_name[algo], digest_len, digest,
				 digest_cache_types_str[type],
				 digest_cache->path_str, digest_cache->serial);
			return digest_cache;
		}

		search_depth++;
	}
out:
	pr_debug("Cache miss for file %pd, digest %s:%*phN of type %s not in digest cache %s:%llu\n",
		 dentry_user, hash_algo_name[algo], digest_len, digest,
		 digest_cache_types_str[type], digest_cache->path_str,
		 digest_cache->serial);
	return NULL;
}
EXPORT_SYMBOL_GPL(digest_cache_htable_lookup);

/**
 * digest_cache_lookup_digest_noretry - Search a digest in digest cache
 * @file_user: File descriptor of the inode whose digest is looked up
 * @digest_cache: Digest cache
 * @digest: Digest to search
 * @algo: Algorithm of the digest to search
 * @type: Digest type
 * @digest_cache_serial: Serial of the found digest cache (updated)
 *
 * This function calls digest_cache_htable_lookup(), or
 * digest_cache_dir_lookup_digest() for directory digest caches, to perform the
 * digest lookup. If those return a valid digest cache, this function
 * updates the digest cache serial.
 *
 * Return: Zero if the digest is found, -ENOENT if the digest is not found,
 *	   -EAGAIN if the dir digest cache changed since get, or a digest cache
 *	   reset occurred.
 */
int digest_cache_lookup_digest_noretry(struct file *file_user,
				       struct digest_cache *digest_cache,
				       const u8 *digest, enum hash_algo algo,
				       enum digest_cache_types type,
				       u64 *digest_cache_serial)
{
	struct digest_cache *found;

	if (test_bit(IS_DIR, &digest_cache->flags)) {
		found = digest_cache_dir_lookup_digest(file_user, digest_cache,
						       digest, algo, type);
		goto out;
	}

	found = digest_cache_htable_lookup(file_user, digest_cache, digest,
					   algo, type);
out:
	if (IS_ERR(found))
		return PTR_ERR(found);
	if (!found)
		return -ENOENT;

	*digest_cache_serial = found->serial;
	return 0;
}
EXPORT_SYMBOL_GPL(digest_cache_lookup_digest_noretry);

/**
 * _digest_cache_lookup_digest - Retrieve digest cache and search a digest
 * @file_user: File descriptor of the inode whose digest is looked up
 * @digest: Digest to search
 * @algo: Algorithm of the digest to search
 * @type: Digest type
 *
 * This function first calls digest_cache_get(), to retrieve the digest cache
 * for the digest lookup.
 *
 * Then, it calls digest_cache_lookup_digest_noretry() to perform the digest
 * lookup.
 *
 * Finally, this function releases the digest cache used for the lookup and
 * returns to the caller.
 *
 * It retries the above up to HTABLE_LOOKUP_MAX_ATTEMPTS times, if
 * digest_cache_lookup_digest_noretry() returns -EAGAIN.
 *
 * Return: The digest cache serial if the digest is found, zero if not.
 */
static u64 _digest_cache_lookup_digest(struct file *file_user,
				       const u8 *digest, enum hash_algo algo,
				       enum digest_cache_types type)
{
	struct digest_cache *digest_cache;
	unsigned int num_attempts = 0;
	u64 found_serial;
	int ret;

	do {
		digest_cache = digest_cache_get(file_user);
		if (!digest_cache)
			return 0;

		ret = digest_cache_lookup_digest_noretry(file_user,
							 digest_cache, digest,
							 algo, type,
							 &found_serial);
		if (ret < 0)
			found_serial = 0;

		digest_cache_put(digest_cache);
	} while (ret == -EAGAIN && ++num_attempts < HTABLE_LOOKUP_MAX_ATTEMPTS);

	return found_serial;
}

/**
 * digest_cache_lookup_digest - Search a digest and track the lookup result
 * @file_user: File descriptor of the inode whose digest is looked up
 * @digest: Digest to search
 * @algo: Algorithm of the digest to search
 * @type: Digest type
 *
 * This function first searches the digest in the digest cache of the lookup
 * result for @algo and @type of the request inode, if the lookup result is
 * still valid, and returns its serial if the digest is found. For performance
 * reasons, it does not check if the digest cache is attached to its path.
 *
 * Otherwise, it samples the generation of the request inode xattr and calls
 * _digest_cache_lookup_digest() to perform the full lookup. If the digest was
 * found, it calls digest_cache_result_set() to store the digest cache serial
 * in the lookup result for @algo and @type of the request inode, unless the
 * xattr generation changed meanwhile.
 *
 * Callers can later check if the lookup result is still valid by calling
 * digest_cache_lookup_revalidate() with the same @algo and @type and the
 * returned serial. Callers can specify at this point if they want to check if
 * the digest cache is attached to its path.
 *
 * Callers must not hold the inode lock of the request inode, due to possible
 * lock inversion with other VFS operations (e.g. rename).
 *
 * Return: The digest cache serial if the digest is found, zero if not.
 */
u64 digest_cache_lookup_digest(struct file *file_user, const u8 *digest,
			       enum hash_algo algo,
			       enum digest_cache_types type)
{
	struct digest_cache *digest_cache, *found;
	struct digest_cache_mark *dig_mark;
	u64 found_serial = 0;
	u64 xattr_gen;

	if (!S_ISREG(file_inode(file_user)->i_mode) ||
	    digest_cache_managed_file(file_user))
		return 0;

	lockdep_assert_not_held(&file_inode(file_user)->i_rwsem);

	/* Attach the mark first, to receive the events during the lookup. */
	dig_mark = digest_cache_get_mark(file_inode(file_user), true);
	if (!dig_mark)
		return 0;

	/* Fast path: search in the digest cache of a valid lookup result. */
	digest_cache = digest_cache_result_get(file_user, dig_mark, algo, type,
					       false);
	if (digest_cache) {
		found = digest_cache_htable_lookup(file_user, digest_cache,
						   digest, algo, type);
		if (!IS_ERR_OR_NULL(found))
			found_serial = found->serial;

		digest_cache_put(digest_cache);

		/* The lookup result already contains the serial. */
		if (found_serial)
			goto out;
	}

	/* Before reading trusted.digest_cache.list during the lookup. */
	mutex_lock(&dig_mark->dig_mutex);
	xattr_gen = dig_mark->xattr_gen;
	mutex_unlock(&dig_mark->dig_mutex);

	found_serial = _digest_cache_lookup_digest(file_user, digest, algo,
						   type);
	if (found_serial)
		digest_cache_result_set(file_user, dig_mark, xattr_gen, algo,
					type, found_serial);
out:
	digest_cache_put_mark(dig_mark);
	return found_serial;
}
EXPORT_SYMBOL_GPL(digest_cache_lookup_digest);

/**
 * digest_cache_htable_free - Free the hash tables
 * @digest_cache: Digest cache
 *
 * This function removes all digests from all hash tables in the digest cache,
 * and frees the memory.
 */
void digest_cache_htable_free(struct digest_cache *digest_cache)
{
	struct digest_cache_htable *h, *h_tmp;
	struct digest_cache_entry *p;
	struct hlist_node *q;
	u32 i;

	list_for_each_entry_safe(h, h_tmp, &digest_cache->htables, next) {
		for (i = 0; i < h->num_slots; i++) {
			hlist_for_each_entry_safe(p, q, &h->slots[i], hnext) {
				hlist_del(&p->hnext);
				pr_debug("Removed digest %s:%*phN from digest cache %s:%llu\n",
					 hash_algo_name[h->algo],
					 hash_digest_size[h->algo], p->digest,
					 digest_cache->path_str,
					 digest_cache->serial);
				kfree(p);
			}
		}

		list_del(&h->next);
		kvfree(h->slots);
		kfree(h);
	}
}

/**
 * digest_cache_dir_htable_init - Initialize the dir digest cache hash table
 * @dir_cache: Directory digest cache
 *
 * This function initializes the directory digest cache hash table from the
 * pre-defined number of slots.
 *
 * Return: Zero on success, -ENOMEM on failure.
 */
int digest_cache_dir_htable_init(struct digest_cache *dir_cache)
{
	dir_cache->dir_slots = kvcalloc(CONFIG_DIGEST_CACHE_DIR_SLOTS,
					sizeof(*dir_cache->dir_slots),
					GFP_KERNEL);
	if (!dir_cache->dir_slots)
		return -ENOMEM;

	return 0;
}

/**
 * digest_cache_dir_htable_add - Add dir entry digest caches to dir htable
 * @dir_cache: Directory digest cache
 * @file_cache: Directory entry digest cache
 *
 * This function adds the directory entries digest cache keyed by their digests
 * in the directory digest cache hash table.
 *
 * It takes the digest cache spinlock to protect against concurrent hash table
 * additions.
 *
 * Return: Zero on success, -ENOMEM on failure.
 */
int digest_cache_dir_htable_add(struct digest_cache *dir_cache,
				struct digest_cache *file_cache)
{
	struct digest_cache_entry_dir *entry_dir;
	struct digest_cache_entry *entry;
	struct digest_cache_htable *h;
	unsigned int key;
	u32 i;

	list_for_each_entry(h, &file_cache->htables, next) {
		for (i = 0; i < h->num_slots; i++) {
			hlist_for_each_entry(entry, &h->slots[i], hnext) {
				entry_dir = kmalloc_obj(*entry_dir, GFP_KERNEL);
				if (!entry_dir)
					return -ENOMEM;

				entry_dir->cache = file_cache;

				key = digest_cache_hash_key(entry->digest,
						CONFIG_DIGEST_CACHE_DIR_SLOTS);
				spin_lock(&dir_cache->lock);
				hlist_add_head_rcu(&entry_dir->hnext,
						   &dir_cache->dir_slots[key]);
				spin_unlock(&dir_cache->lock);
			}
		}
	}

	return 0;
}

/**
 * digest_cache_dir_htable_lookup - Lookup digest by dir digest cache hash table
 * @file_user: File descriptor of the file whose digest is looked up
 * @dir_cache: Dir digest cache
 * @digest: Digest to search
 * @algo: Algorithm of the digest to search
 * @type: Digest type
 *
 * This function retrieves under RCU read lock the directory entries digest
 * caches indexed by the passed digests, and then searches the digests in them.
 *
 * Return: A file digest cache if the digest is found, NULL if not,
 *	   or the -EAGAIN error pointer if a digest cache reset occurred.
 */
struct digest_cache *
digest_cache_dir_htable_lookup(struct file *file_user,
			       struct digest_cache *dir_cache, const u8 *digest,
			       enum hash_algo algo,
			       enum digest_cache_types type)
{
	struct digest_cache_entry_dir *entry_dir;
	struct digest_cache *found = NULL;
	unsigned int key;

	key = digest_cache_hash_key(digest, CONFIG_DIGEST_CACHE_DIR_SLOTS);

	rcu_read_lock();
	hlist_for_each_entry_rcu(entry_dir, &dir_cache->dir_slots[key], hnext) {
		found = digest_cache_htable_lookup(file_user, entry_dir->cache,
						   digest, algo, type);
		if (found)
			break;
	}
	rcu_read_unlock();
	return found;
}

/**
 * digest_cache_dir_htable_free - Free the directory digest cache hash table
 * @dir_cache: Dir digest cache
 *
 * Free the directory digest cache hash table and the slots.
 */
void digest_cache_dir_htable_free(struct digest_cache *dir_cache)
{
	struct digest_cache_entry_dir *entry_dir;
	struct hlist_node *q;
	unsigned int i;

	if (!dir_cache->dir_slots)
		return;

	for (i = 0; i < CONFIG_DIGEST_CACHE_DIR_SLOTS; i++) {
		hlist_for_each_entry_safe(entry_dir, q,
					  &dir_cache->dir_slots[i], hnext) {
			hlist_del(&entry_dir->hnext);
			kfree(entry_dir);
		}
	}

	kvfree(dir_cache->dir_slots);
}
