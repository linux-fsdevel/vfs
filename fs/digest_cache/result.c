// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Manage lookup results.
 */

#define pr_fmt(fmt) "digest_cache: "fmt

#include "internal.h"

/**
 * digest_cache_result_find - Find the lookup result for algorithm and type
 * @file_user: File descriptor of the request inode
 * @dig_mark: Digest cache mark of the request inode
 * @algo: Digest algorithm
 * @type: Digest type
 *
 * This function searches the lookup result for @algo and @type among the
 * lookup results of the request inode. Must be called with dig_mutex held.
 *
 * Return: The lookup result if found, NULL otherwise.
 */
static struct digest_cache_result *
digest_cache_result_find(struct file *file_user,
			 struct digest_cache_mark *dig_mark,
			 enum hash_algo algo, enum digest_cache_types type)
{
	struct digest_cache_result *result, *found = NULL;

	lockdep_assert_held(&dig_mark->dig_mutex);

	hlist_for_each_entry(result, &dig_mark->results, list) {
		if (result->algo == algo && result->type == type) {
			found = result;
			break;
		}
	}

	pr_debug("%s lookup result for file %pd, algo %s and type %s, serial %llu\n",
		 (found) ? "Found" : "Not found", file_dentry(file_user),
		 hash_algo_name[algo], digest_cache_types_str[type],
		 (found) ? found->serial : 0);

	return found;
}

/**
 * digest_cache_result_set - Store the found digest cache serial
 * @file_user: File descriptor of the request inode
 * @dig_mark: Digest cache mark of the request inode
 * @xattr_gen: Generation of the request inode xattr sampled before the lookup
 * @algo: Algorithm of the digest looked up
 * @type: Type of the digest looked up
 * @digest_cache_serial: Serial of the found digest cache
 *
 * This function stores @digest_cache_serial in the lookup result for @algo and
 * @type of the request inode, replacing the previous serial, or creates the
 * lookup result if it does not exist.
 *
 * Nothing is stored if the generation of the request inode xattr changed
 * since @xattr_gen was sampled, since the trusted.digest_cache.list xattr
 * might have changed after the lookup read it. A missing lookup result is
 * not an error, it only causes a new lookup.
 */
void digest_cache_result_set(struct file *file_user,
			     struct digest_cache_mark *dig_mark, u64 xattr_gen,
			     enum hash_algo algo, enum digest_cache_types type,
			     u64 digest_cache_serial)
{
	struct digest_cache_result *result, *new_result;
	bool stored = false;

	/* May be NULL, the existing lookup result can still be updated. */
	new_result = kzalloc_obj(*new_result);

	mutex_lock(&dig_mark->dig_mutex);
	if (dig_mark->xattr_gen != xattr_gen) {
		pr_debug("File %pd, digest cache mark (%llu)/current(%llu) xattr gen mismatch\n",
			 file_dentry(file_user), dig_mark->xattr_gen,
			 xattr_gen);
		goto out;
	}

	result = digest_cache_result_find(file_user, dig_mark, algo, type);
	if (result) {
		result->serial = digest_cache_serial;
		stored = true;
	} else if (new_result) {
		new_result->algo = algo;
		new_result->type = type;
		new_result->serial = digest_cache_serial;
		hlist_add_head(&new_result->list, &dig_mark->results);
		new_result = NULL;
		stored = true;
	}
out:
	mutex_unlock(&dig_mark->dig_mutex);

	pr_debug("%s serial %llu to lookup result of file %pd\n",
		 (stored) ? "Set" : "Not setting", digest_cache_serial,
		 file_dentry(file_user));

	kfree(new_result);
}

/**
 * digest_cache_result_del - Delete a lookup result with the given serial
 * @file_user: File descriptor of the request inode
 * @dig_mark: Digest cache mark of the request inode
 * @algo: Digest algorithm
 * @type: Digest type
 * @digest_cache_serial: Serial of the digest cache in the lookup result
 *
 * This function deletes the lookup result for @algo and @type, if it still
 * contains @digest_cache_serial (a new lookup might have replaced it).
 */
static void digest_cache_result_del(struct file *file_user,
				    struct digest_cache_mark *dig_mark,
				    enum hash_algo algo,
				    enum digest_cache_types type,
				    u64 digest_cache_serial)
{
	struct digest_cache_result *result;

	mutex_lock(&dig_mark->dig_mutex);
	result = digest_cache_result_find(file_user, dig_mark, algo, type);
	if (result && result->serial == digest_cache_serial)
		hlist_del(&result->list);
	else
		result = NULL;
	mutex_unlock(&dig_mark->dig_mutex);

	pr_debug("%s lookup result for file %pd, algo %s, type %s and serial %llu\n",
		 (result) ? "Deleted" : "Not found or replaced",
		 file_dentry(file_user), hash_algo_name[algo],
		 digest_cache_types_str[type], digest_cache_serial);

	kfree(result);
}

/**
 * digest_cache_result_check - Check the digest cache of a lookup result
 * @file_user: File descriptor of the request inode
 * @dig_mark: Digest cache mark of the request inode
 * @algo: Digest algorithm of the lookup result
 * @type: Digest type of the lookup result
 * @digest_cache_serial: Serial of the digest cache in the lookup result
 * @check_path: Whether to check that the digest cache path still resolves
 *
 * This function returns a reference of the digest cache with
 * @digest_cache_serial, if the digest cache still exists and is not reset
 * (also checking its path, if @check_path is true). Otherwise, it deletes the
 * lookup result for @algo and @type, since it cannot become valid again.
 *
 * Return: A digest cache reference if the lookup result is valid, NULL
 *	   otherwise.
 */
static struct digest_cache *
digest_cache_result_check(struct file *file_user,
			  struct digest_cache_mark *dig_mark,
			  enum hash_algo algo, enum digest_cache_types type,
			  u64 digest_cache_serial, bool check_path)
{
	struct digest_cache *digest_cache;

	digest_cache = digest_cache_get_from_serial(digest_cache_serial);
	if (digest_cache &&
	    !digest_cache_check_reset(digest_cache, check_path)) {
		pr_debug("Lookup result with serial %llu still valid\n",
			 digest_cache_serial);
		return digest_cache;
	}

	pr_debug("Lookup result with serial %llu of file %pd not valid anymore\n",
		 digest_cache_serial, file_dentry(file_user));

	if (digest_cache)
		digest_cache_put(digest_cache);

	digest_cache_result_del(file_user, dig_mark, algo, type,
				digest_cache_serial);
	return NULL;
}

/**
 * digest_cache_result_get - Get the digest cache of a valid lookup result
 * @file_user: File descriptor of the request inode
 * @dig_mark: Digest cache mark of the request inode
 * @algo: Digest algorithm
 * @type: Digest type
 * @check_path: Whether to check that the digest cache path still resolves
 *
 * This function searches the lookup result for @algo and @type, and calls
 * digest_cache_result_check() to get a reference of its digest cache, if the
 * lookup result is still valid.
 *
 * Return: A digest cache reference if the lookup result is valid, NULL
 *	   otherwise.
 */
struct digest_cache *
digest_cache_result_get(struct file *file_user,
			struct digest_cache_mark *dig_mark, enum hash_algo algo,
			enum digest_cache_types type, bool check_path)
{
	struct digest_cache_result *result;
	u64 digest_cache_serial = 0;

	mutex_lock(&dig_mark->dig_mutex);
	result = digest_cache_result_find(file_user, dig_mark, algo, type);
	if (result)
		digest_cache_serial = result->serial;
	mutex_unlock(&dig_mark->dig_mutex);

	if (!digest_cache_serial)
		return NULL;

	return digest_cache_result_check(file_user, dig_mark, algo, type,
					 digest_cache_serial, check_path);
}

/**
 * digest_cache_lookup_revalidate - Check if a lookup must be redone
 * @file_user: File descriptor of the inode whose digest was looked up
 * @algo: Digest algorithm of the lookup result to revalidate
 * @type: Digest type of the lookup result to revalidate
 * @digest_cache_serial: Serial returned by digest_cache_lookup_digest()
 * @check_path: Whether to check that the digest cache path still resolves
 *
 * This function checks if the lookup result found with a previous
 * digest_cache_lookup_digest() call for @file_user is still valid.
 *
 * A lookup result is not valid anymore if the trusted.digest_cache.list xattr
 * of the request inode might have changed, if a new lookup for the same
 * digest algorithm and type found a different digest cache, or if the digest
 * cache with @digest_cache_serial was reset or freed. In the latter case, the
 * lookup result is removed, since it cannot become valid again. If
 * @check_path is true, this function also checks that the path of the digest
 * cache still resolves to the digest list the digest cache was created from
 * (e.g. after renaming or mounting on its parent directories, which do not
 * cause a reset).
 *
 * Callers must call digest_cache_lookup_digest() again if this function
 * returns true. They must also discard @digest_cache_serial if the file
 * content might have changed, since the Integrity Digest Cache does not
 * track it.
 *
 * It does not read files, and walks paths only if @check_path is true. It
 * takes dig_mutex, so it must be called in process context.
 *
 * If @check_path is true, callers must not hold the inode lock of the
 * request inode, due to possible lock inversion with other VFS operations
 * (e.g. rename).
 *
 * Return: True if the lookup must be redone (also if @digest_cache_serial is
 *	   zero), false otherwise.
 */
bool digest_cache_lookup_revalidate(struct file *file_user,
				    enum hash_algo algo,
				    enum digest_cache_types type,
				    u64 digest_cache_serial, bool check_path)
{
	struct digest_cache_mark *dig_mark;
	struct digest_cache *digest_cache;
	bool valid = false;

	if (!digest_cache_serial)
		return true;

	if (!S_ISREG(file_inode(file_user)->i_mode) ||
	    digest_cache_managed_file(file_user))
		return true;

	/* The path walk might take directory locks. */
	if (check_path)
		lockdep_assert_not_held(&file_inode(file_user)->i_rwsem);

	dig_mark = digest_cache_get_mark(file_inode(file_user), false);
	if (!dig_mark)
		return true;

	digest_cache = digest_cache_result_get(file_user, dig_mark, algo, type,
					       check_path);
	if (digest_cache) {
		valid = (digest_cache->serial == digest_cache_serial);
		digest_cache_put(digest_cache);
	}

	digest_cache_put_mark(dig_mark);
	return !valid;
}
EXPORT_SYMBOL_GPL(digest_cache_lookup_revalidate);

/**
 * digest_cache_result_changed - Remove all the lookup results
 * @filename: File name of the file whose results changed
 * @filename_len: Length of @filename
 * @dig_mark: Digest cache mark of the request inode
 *
 * This function increments the generation of the request inode xattr and
 * removes all the lookup results, since the trusted.digest_cache.list xattr
 * might have changed. Lookups in progress do not store their result, since
 * they sampled the previous generation.
 *
 * Must be called with dig_mutex held.
 */
void digest_cache_result_changed(const char *filename,
				 unsigned int filename_len,
				 struct digest_cache_mark *dig_mark)
{
	struct digest_cache_result *result;
	struct hlist_node *tmp;

	lockdep_assert_held(&dig_mark->dig_mutex);

	dig_mark->xattr_gen++;

	pr_debug("File %.*s, bumped xattr gen to %llu\n", (int)filename_len,
		 filename, dig_mark->xattr_gen);

	hlist_for_each_entry_safe(result, tmp, &dig_mark->results, list) {
		hlist_del(&result->list);
		kfree(result);
	}
}

/**
 * digest_cache_result_free - Free the lookup results
 * @dig_mark: Digest cache mark of the request inode
 *
 * This function frees all the lookup results stored in the digest cache mark.
 * Called by free_mark(). The mark is no longer reachable, no locking needed.
 */
void digest_cache_result_free(struct digest_cache_mark *dig_mark)
{
	struct digest_cache_result *result;
	struct hlist_node *tmp;

	hlist_for_each_entry_safe(result, tmp, &dig_mark->results, list) {
		hlist_del(&result->list);
		kfree(result);
	}
}
