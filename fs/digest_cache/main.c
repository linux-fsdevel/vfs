// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the main code of the Integrity Digest Cache.
 */

#define pr_fmt(fmt) "digest_cache: "fmt

#include <linux/init_task.h>
#include <linux/module.h>
#include <linux/cred.h>
#include "internal.h"

struct fsnotify_group *digest_cache_group __ro_after_init;
static struct kmem_cache *digest_cache_mark_cachep __ro_after_init;

struct cred *digest_cache_cred __ro_after_init;

/**
 * digest_cache_get_mark - Get/set digest cache mark
 * @inode: Inode the digest cache mark is obtained from/set to
 * @alloc: Whether or not the digest cache mark should be allocated
 *
 * This function attempts to get the Integrity Digest Cache-specific inode
 * fsnotify mark. If not present and @alloc is true, allocate, initialize and
 * add one. The reference must be released by calling fsnotify_put_mark().
 *
 * Since there is a window between getting and adding a mark, it can happen that
 * a mark already exists when trying to add one. In that case, put the
 * constructed one and use the added one. Otherwise, return the added mark.
 *
 * Return: A digest_cache_mark structure if found/allocated, NULL otherwise.
 */
struct digest_cache_mark *digest_cache_get_mark(struct inode *inode, bool alloc)
{
	struct fsnotify_mark *inode_mark;
	struct digest_cache_mark *dig_mark;
	int ret;

	if (!digest_cache_group)
		return NULL;

	inode_mark = fsnotify_find_inode_mark(inode, digest_cache_group);
	if (inode_mark)
		return digest_cache_mark_inode(inode_mark);

	if (!alloc)
		return NULL;

	dig_mark = kmem_cache_zalloc(digest_cache_mark_cachep, GFP_KERNEL);
	if (!dig_mark)
		return NULL;

	mutex_init(&dig_mark->dig_mutex);

	fsnotify_init_mark(&dig_mark->mark, digest_cache_group);
	dig_mark->mark.flags |= FSNOTIFY_MARK_FLAG_NO_IREF;

	ret = fsnotify_add_inode_mark(&dig_mark->mark, inode, 0);
	if (!ret)
		return dig_mark;

	fsnotify_put_mark(&dig_mark->mark);

	if (ret != -EEXIST)
		return NULL;

	inode_mark = fsnotify_find_inode_mark(inode, digest_cache_group);
	if (!inode_mark)
		return NULL;

	return digest_cache_mark_inode(inode_mark);
}

/**
 * digest_cache_managed_file - Check if the passed file desc is managed by us
 * @file: File descriptor to check
 *
 * Determine if the passed file descriptor is managed by the Integrity Digest
 * Cache.
 *
 * Return: True if yes, false otherwise.
 */
bool digest_cache_managed_file(struct file *file)
{
	return (file->f_cred == digest_cache_cred);
}
EXPORT_SYMBOL_GPL(digest_cache_managed_file);

/**
 * digest_cache_free - Free all memory occupied by the digest cache
 * @digest_cache: Digest cache
 *
 * This function frees the memory occupied by the digest cache.
 */
static void digest_cache_free(struct digest_cache *digest_cache)
{
	pr_debug("Freed digest cache %s:%llu\n", digest_cache->path_str,
		 digest_cache->serial);
	kfree(digest_cache->path_str);
	kfree_rcu(digest_cache, rcu);
}

/**
 * _digest_cache_put - Release a digest cache reference
 * @digest_cache: Digest cache
 * @caller: Calling function
 * @line: Line in the source file of the function call
 *
 * This function decrements the reference count of the digest cache passed as
 * argument. If the reference count reaches zero, it calls digest_cache_free()
 * to free the digest cache.
 */
static void _digest_cache_put(struct digest_cache *digest_cache,
			      const char *caller, int line)
{
	struct digest_cache *to_free;

	to_free = _digest_cache_unref(digest_cache, caller, line);
	if (!to_free)
		return;

	digest_cache_free(to_free);
}

/**
 * digest_cache_put - Release a digest cache reference
 * @digest_cache: Digest cache
 *
 * Call _digest_cache_put() with the caller information.
 */
void digest_cache_put(struct digest_cache *digest_cache)
{
	_digest_cache_put(digest_cache, __func__, __LINE__);
}
EXPORT_SYMBOL_GPL(digest_cache_put);

/**
 * digest_cache_free_mark - free mark and release the digest cache reference
 * @inode_mark: Inode fsnotify mark
 *
 * On inode eviction/unlink/fs unmount, this function releases the reference
 * to the digest cache stored in the digest_cache_mark structure, and puts the
 * digest_cache_mark itself.
 */
static void digest_cache_free_mark(struct fsnotify_mark *inode_mark)
{
	struct digest_cache_mark *dig_mark;

	dig_mark = digest_cache_mark_inode(inode_mark);
	mutex_destroy(&dig_mark->dig_mutex);
	if (dig_mark->dig_owner)
		digest_cache_put(dig_mark->dig_owner);

	kmem_cache_free(digest_cache_mark_cachep, dig_mark);
}

static const struct fsnotify_ops digest_cache_fsnotify_ops = {
	.free_mark = digest_cache_free_mark,
};

/**
 * digest_cache_init_cred - Initialize the Integrity Digest Cache credentials
 *
 * This function initializes the Integrity Digest Cache credentials, used for
 * internal file open. It clears all the capabilities, since they are not
 * necessary for the operations.
 *
 * Return: The created credentials on success, NULL on error.
 */
static struct cred *digest_cache_init_cred(void)
{
	struct cred *cred;

	cred = prepare_kernel_cred(&init_task);
	if (!cred)
		return NULL;

	cap_clear(cred->cap_inheritable);
	cap_clear(cred->cap_permitted);
	cap_clear(cred->cap_effective);
	cap_clear(cred->cap_bset);
	cap_clear(cred->cap_ambient);
	return cred;
}

/**
 * digest_cache_do_init - Initialize the Integrity Digest Cache
 *
 * This function initializes the Integrity Digest Cache.
 */
static int __init digest_cache_do_init(void)
{
	struct fsnotify_group *new_group;
	int ret;

	digest_cache_mark_cachep = KMEM_CACHE(digest_cache_mark, SLAB_PANIC);

	new_group = fsnotify_alloc_group(&digest_cache_fsnotify_ops, 0);
	if (IS_ERR(new_group))
		return PTR_ERR(new_group);

	digest_cache_cred = digest_cache_init_cred();
	if (!digest_cache_cred) {
		ret = -ENOMEM;
		goto out_group;
	}

	digest_cache_group = new_group;
	return 0;
out_group:
	fsnotify_put_group(new_group);
	return ret;
}

module_init(digest_cache_do_init);

MODULE_AUTHOR("Roberto Sassu <roberto.sassu@huawei.com>");
MODULE_DESCRIPTION("Integrity Digest Cache module for digest lookup");
MODULE_LICENSE("Dual MIT/GPL");
