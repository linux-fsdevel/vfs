// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Manage digest caches from directories.
 */

#define pr_fmt(fmt) "digest_cache: "fmt
#include <linux/namei.h>
#include <linux/file.h>

#include "internal.h"

/**
 * digest_cache_dir_iter - Digest cache directory iterator
 * @__ctx: iterate_dir() context
 * @name: Name of file in the accessed directory
 * @namelen: String length of @name
 * @offset: Current position in the directory stream (see man readdir)
 * @ino: Inode number
 * @d_type: File type
 *
 * This function stores the names of the files in the containing directory in
 * a linked list. If they are in the format
 * <seq num>-<digest list format>-<digest list name>, this function orders them
 * by seq num, so that digest lists are processed in the desired order.
 * Otherwise, if <seq num>- is not included, it adds the name at the end of
 * the list.
 *
 * If a dir_entry allocation fails, this function stores the error in the
 * callback buffer, so that it can be returned by
 * digest_cache_dir_add_entries().
 *
 * Return: True to continue processing, false to stop.
 */
static bool digest_cache_dir_iter(struct dir_context *__ctx, const char *name,
				  int namelen, loff_t offset, u64 ino,
				  unsigned int d_type)
{
	struct digest_cache_dir_entry *new_entry, *p;
	struct digest_cache_readdir_cb *ctx;
	unsigned int seq_num;
	char *separator;
	int ret;

	ctx = container_of(__ctx, typeof(*ctx), ctx);

	/* Ignore DT_UNKNOWN. */
	if (d_type != DT_REG)
		return true;

	if (ctx->digest_cache->dir_num_entries == INT_MAX - 1) {
		ctx->ret = -E2BIG;
		return false;
	}

	new_entry = kmalloc(struct_size(new_entry, name, namelen + 1),
			    GFP_KERNEL);
	if (!new_entry) {
		ctx->ret = -ENOMEM;
		return false;
	}

	memcpy(new_entry->name, name, namelen);
	new_entry->name[namelen] = '\0';
	new_entry->seq_num = UINT_MAX;
	new_entry->digest_cache = NULL;
	new_entry->cur_entries_added = 0;
	ctx->digest_cache->dir_num_entries++;

	if (new_entry->name[0] < '0' || new_entry->name[0] > '9')
		goto out;

	separator = strchr(new_entry->name, '-');
	if (!separator)
		goto out;

	*separator = '\0';
	ret = kstrtouint(new_entry->name, 10, &seq_num);
	*separator = '-';
	if (ret < 0)
		goto out;

	new_entry->seq_num = seq_num;

	list_for_each_entry(p, &ctx->digest_cache->dir_entries, list) {
		if (seq_num < p->seq_num) {
			list_add(&new_entry->list, p->list.prev);
			pr_debug("Added %s before %s in dir list\n",
				 new_entry->name, p->name);
			return true;
		}
	}
out:
	list_add_tail(&new_entry->list, &ctx->digest_cache->dir_entries);
	pr_debug("Added %s to tail of dir list\n", new_entry->name);
	return true;
}

/**
 * digest_cache_dir_add_entries - Add dir entries to a dir digest cache
 * @digest_list_path: Path structure of the digest list directory
 * @digest_cache: Dir digest cache
 *
 * This function iterates over the entries of a directory, creates a linked
 * list of file names from that directory.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_dir_add_entries(struct path *digest_list_path,
				 struct digest_cache *digest_cache)
{
	struct file *dir_file;
	struct digest_cache_readdir_cb buf = {
		.ctx.actor = digest_cache_dir_iter,
		.ctx.pos = 0,
		.digest_cache = digest_cache,
		.ret = 0,
	};
	int ret;

	ret = digest_cache_dir_htable_init(digest_cache);
	if (ret < 0)
		return ret;

	dir_file = kernel_file_open(digest_list_path, O_RDONLY,
				    digest_cache_cred);
	if (IS_ERR(dir_file)) {
		ret = PTR_ERR(dir_file);
		pr_debug("Unable to open digest list directory %s, ret: %d\n",
			 digest_cache->path_str, ret);
		return ret;
	}

	ret = iterate_dir(dir_file, &buf.ctx);
	if (ret < 0 || buf.ret < 0) {
		pr_debug("Failed to iterate directory %s\n",
			 digest_cache->path_str);
		if (ret == 0)
			ret = buf.ret;
	}

	fput(dir_file);
	return ret;
}

/**
 * digest_cache_dir_entry_create - Create a digest cache for a directory entry
 * @file_user: File descriptor of the file whose digest is looked up
 * @dir_cache: Directory digest cache
 * @dir_path: Path structure of the directory
 * @dir_entry: Directory entry
 *
 * This function attempts to create a digest cache for the passed directory
 * entry. If the operation is successful, it tries to pin under the directory
 * digest cache spinlock the directory entry digest cache to the directory
 * digest cache. If pinning fails, it releases the reference returned by
 * digest_cache_create().
 *
 * Then, after pinning, this function calls digest_cache_dir_htable_add() to
 * associate the file digest cache digests to the respective file digest caches
 * in the directory digest cache hash table.
 *
 * Finally, it increases the number of directory entries added and stores the
 * number in the directory entry under the directory digest cache spinlock.
 * Incrementing the number of directory entries for which the digests were
 * indexed is done with release, to ensure that digest_cache_dir_lookup_digest()
 * sees the updated value before lookup.
 *
 * Return: A digest cache pointer on success, NULL otherwise.
 */
static struct digest_cache *
digest_cache_dir_entry_create(struct file *file_user,
			      struct digest_cache *dir_cache,
			      struct path *dir_path,
			      struct digest_cache_dir_entry *dir_entry)
{
	struct digest_cache *cache, *entry_cache;
	unsigned int cur_added = INT_MAX;
	int ret;

	cache = digest_cache_create(file_user, dir_path, dir_cache->path_str,
				    dir_entry->name, dir_cache->seq_num);
	if (!cache) {
		pr_debug("Digest cache for directory entry %s/%s not created (ignore)\n",
			 dir_cache->path_str, dir_entry->name);
		return NULL;
	}

	spin_lock(&dir_cache->lock);
	entry_cache = dir_entry->digest_cache;
	if (!entry_cache)
		dir_entry->digest_cache = cache;
	spin_unlock(&dir_cache->lock);

	if (entry_cache) {
		digest_cache_put(cache);
		return entry_cache;
	}

	ret = digest_cache_dir_htable_add(dir_cache, cache);

	spin_lock(&dir_cache->lock);
	if (!ret)
		/* Pairs with atomic_read_acquire() in dir lookup digest. */
		cur_added =
		  atomic_inc_return_release(&dir_cache->dir_entries_added);

	dir_entry->cur_entries_added = cur_added;
	spin_unlock(&dir_cache->lock);

	return cache;
}

/**
 * digest_cache_dir_lookup_digest - Lookup a digest
 * @file_user: File descriptor of the file whose digest is looked up
 * @digest_cache: Dir digest cache
 * @digest: Digest to search
 * @algo: Algorithm of the digest to search
 * @type: Digest type
 *
 * This function obtains again the directory digest cache from the path string
 * (to get the path structure for looking up the directory entries) and checks
 * that the one passed to this function and the one obtained are the same.
 *
 * Then, this function calls digest_cache_dir_htable_lookup() to find the
 * directory entry digest cache from the digest, by using the directory digest
 * cache hash table first.
 *
 * If the digest is not found, and not all directory entries digest caches were
 * in the directory hash table before the lookup, it iterates over the linked
 * list created by digest_cache_dir_add_entries(), skips the directory entries
 * whose number of added directory entries is lower or equal than the value read
 * before the directory lookup, and searches the digest in the remaining
 * directory entries digest caches.
 *
 * Finally, it resets the directory digest cache if the digest cache with the
 * matching digest is reset, to rebuild the directory digest cache with fresh
 * directory entries digest caches.
 *
 * Return: A digest cache pointer if the digest is found, NULL if not, the
 *         -EAGAIN error pointer if the dir digest cache changed since get.
 */
struct digest_cache *
digest_cache_dir_lookup_digest(struct file *file_user,
			       struct digest_cache *digest_cache,
			       const u8 *digest, enum hash_algo algo,
			       enum digest_cache_types type)
{
	struct digest_cache *dir_cache, *cache, *found = NULL;
	unsigned int cur_added, cur_entries_added;
	struct digest_cache_dir_entry *dir_entry;
	struct path dir_path;
	int ret;

	if (list_empty(&digest_cache->dir_entries))
		return NULL;

	if (digest_cache_check_reset(digest_cache, false))
		return ERR_PTR(-EAGAIN);

	scoped_with_init_fs()
		ret = kern_path(digest_cache->path_str, 0, &dir_path);
	if (ret < 0) {
		pr_debug("Cannot find path %s\n", digest_cache->path_str);
		return NULL;
	}

	dir_cache = digest_cache_create(file_user, &dir_path,
					digest_cache->path_str, NULL,
					digest_cache->seq_num);
	if (dir_cache != digest_cache) {
		pr_debug("Dir digest cache mismatch for path %s\n",
			 digest_cache->path_str);

		if (dir_cache) {
			digest_cache_put(dir_cache);
			found = ERR_PTR(-EAGAIN);
		}

		path_put(&dir_path);
		return found;
	}

	/* Pairs with atomic_inc_return_release() in dir entry create. */
	cur_added = atomic_read_acquire(&digest_cache->dir_entries_added);

	found = digest_cache_dir_htable_lookup(file_user, digest_cache, digest,
					       algo, type);
	if (found || cur_added == digest_cache->dir_num_entries)
		goto out;

	list_for_each_entry(dir_entry, &digest_cache->dir_entries, list) {
		spin_lock(&dir_cache->lock);
		cur_entries_added = dir_entry->cur_entries_added;
		if (cur_entries_added && cur_entries_added <= cur_added) {
			spin_unlock(&dir_cache->lock);
			continue;
		}

		cache = dir_entry->digest_cache;
		spin_unlock(&dir_cache->lock);

		if (!cache)
			cache = digest_cache_dir_entry_create(file_user,
							      dir_cache,
							      &dir_path,
							      dir_entry);

		if (!cache)
			continue;

		found = digest_cache_htable_lookup(file_user, cache, digest,
						   algo, type);
		if (found)
			break;
	}
out:
	if (found == ERR_PTR(-EAGAIN)) {
		pr_debug("Resetting %s due to dir entry RESET\n",
			 digest_cache->path_str);
		set_bit(RESET, &digest_cache->flags);
	}

	digest_cache_put(dir_cache);
	path_put(&dir_path);
	return found;
}

/**
 * digest_cache_dir_lookup_filename - Lookup a file name
 * @file_user: File descriptor of the inode the digest cache will be used for
 * @dir_path: Path structure of the digest list directory
 * @path_str: Path string of the digest list directory
 * @filename: File name of the digest list to search
 * @seq_num: Digest cache sequence number
 *
 * This function iterates over the linked list created by
 * digest_cache_dir_add_entries() and searches for a directory entry with name
 * matching the passed file name.
 *
 * If no digest cache was pinned for the current directory entry (checked under
 * the directory digest cache spinlock), it calls
 * digest_cache_dir_entry_create() to create and pin the digest cache, and add
 * its digests to the directory digest cache hash table.
 *
 * If the name matches, this function takes a new reference of the directory
 * entry digest cache (if exists) and returns it to the caller.
 *
 * After the digests of all directory entries digest cache are added to the
 * directory digest cache hash table, this function calls
 * digest_cache_prefetch_disable() to disable prefetching.
 *
 * Finally, it resets the directory digest cache if the digest cache with the
 * matching file name is reset, to rebuild the directory digest cache with fresh
 * directory entries digest caches. It also releases the found digest cache and
 * returns NULL to fall back to direct digest cache creation.
 *
 * Return: A digest cache reference if the file name is found, NULL if not.
 */
struct digest_cache *
digest_cache_dir_lookup_filename(struct file *file_user, struct path *dir_path,
				 const char *path_str, const char *filename,
				 u64 seq_num)
{
	struct digest_cache *dir_cache, *cache, *found = NULL;
	struct digest_cache_dir_entry *dir_entry;
	bool filename_found;

	/* Always lookup on the current dir digest cache, even if it changed. */
	dir_cache = digest_cache_create(file_user, dir_path, path_str, NULL,
					seq_num);
	if (!dir_cache) {
		pr_debug("Cannot create dir digest cache for %s\n", path_str);
		return NULL;
	}

	list_for_each_entry(dir_entry, &dir_cache->dir_entries, list) {
		filename_found = !strcmp(dir_entry->name, filename);

		spin_lock(&dir_cache->lock);
		cache = dir_entry->digest_cache;
		spin_unlock(&dir_cache->lock);

		if (!cache)
			cache = digest_cache_dir_entry_create(file_user,
							      dir_cache,
							      dir_path,
							      dir_entry);

		if (filename_found) {
			if (cache)
				found = digest_cache_ref(cache);
			break;
		}
	}

	/*
	 * All entries pinned and indexed: nothing left to prefetch.
	 * No acquire needed: nothing here depends on the data published
	 * before the _release() in dir entry create.
	 */
	if (atomic_read(&dir_cache->dir_entries_added) ==
	    dir_cache->dir_num_entries)
		digest_cache_prefetch_disable(dir_path, path_str);

	if (found && digest_cache_check_reset(found, false)) {
		pr_debug("Resetting %s due to dir entry RESET\n",
			 dir_cache->path_str);
		set_bit(RESET, &dir_cache->flags);
		digest_cache_put(found);
		found = NULL;
	}

	digest_cache_put(dir_cache);
	return found;
}

/**
 * digest_cache_dir_free - Free the stored file list and put digest caches
 * @digest_cache: Dir digest cache
 *
 * This function frees the file list created by digest_cache_dir_add_entries(),
 * and puts the digest cache of each directory entry, if a reference exists.
 */
void digest_cache_dir_free(struct digest_cache *digest_cache)
{
	struct digest_cache_dir_entry *p, *q;

	list_for_each_entry_safe(p, q, &digest_cache->dir_entries, list) {
		if (p->digest_cache)
			digest_cache_put(p->digest_cache);

		list_del(&p->list);
		kfree(p);
	}

	digest_cache_dir_htable_free(digest_cache);
}
