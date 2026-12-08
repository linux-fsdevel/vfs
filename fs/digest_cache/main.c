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
#include <linux/namei.h>
#include "internal.h"

static atomic64_t digest_cache_next_serial;
static DEFINE_XARRAY(digest_cache_serials);

struct fsnotify_group *digest_cache_group __ro_after_init;
static struct kmem_cache *digest_cache_mark_cachep __ro_after_init;

struct cred *digest_cache_cred __ro_after_init;
char *digest_cache_def_path_str;
atomic64_t digest_cache_seq_num;
DECLARE_RWSEM(digest_cache_change_sem);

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
	INIT_HLIST_HEAD(&dig_mark->results);

	fsnotify_init_mark(&dig_mark->mark, digest_cache_group);
	dig_mark->mark.flags |= FSNOTIFY_MARK_FLAG_NO_IREF;
	dig_mark->mark.mask = S_ISDIR(inode->i_mode) ? DIGEST_CACHE_DIR_MASK :
						       DIGEST_CACHE_FILE_MASK;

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
 * This function unindexes the digest cache from its serial, and frees the
 * memory occupied by the digest cache.
 */
static void digest_cache_free(struct digest_cache *digest_cache)
{
	xa_cmpxchg(&digest_cache_serials, (unsigned long)digest_cache->serial,
		   digest_cache, NULL, 0);

	digest_cache_htable_free(digest_cache);
	digest_cache_verif_free(digest_cache);
	digest_cache_dir_free(digest_cache);

	pr_debug("Freed digest cache %s:%llu\n", digest_cache->path_str,
		 digest_cache->serial);
	kfree(digest_cache->path_str);
	kfree_rcu(digest_cache, rcu);
}

/**
 * digest_cache_init - Initialize the digest cache
 * @digest_list_path: Path structure of the digest list
 * @digest_cache: Digest cache being created
 *
 * Initialize the digest cache by calling digest_cache_populate() for regular
 * files, or by calling digest_cache_dir_add_entries() for the digest list
 * directory (also the IS_DIR flag is set). Set the INVALID_CLEAR digest cache
 * flag on transient errors, or INVALID_KEEP on the remaining ones (considered
 * permanent).
 */
static void digest_cache_init(struct path *digest_list_path,
			      struct digest_cache *digest_cache)
{
	struct inode *inode;
	bool retry = true;
	int ret = 0;

	inode = d_backing_inode(digest_list_path->dentry);
	if (S_ISREG(inode->i_mode)) {
		ret = digest_cache_populate(digest_list_path, digest_cache);
	} else if (S_ISDIR(inode->i_mode)) {
		set_bit(IS_DIR, &digest_cache->flags);

		ret = digest_cache_dir_add_entries(digest_list_path,
						   digest_cache);
	}

	if (ret < 0) {
		if (ret == -ENOMEM || ret == -ETXTBSY || ret == -EBUSY ||
		    ret == -EAGAIN || ret == -EINTR || ret == -ENOKEY) {
			set_bit(INVALID_CLEAR, &digest_cache->flags);
		} else {
			set_bit(INVALID_KEEP, &digest_cache->flags);
			retry = false;
		}

		pr_debug("Failed to initialize digest cache %s:%llu ret: %d (%s)\n",
			 digest_cache->path_str, digest_cache->serial, ret,
			 (retry) ? "retry" : "keep");
	}
}

/**
 * digest_cache_alloc_init - Allocate and initialize a new digest cache
 * @path_str: Path string of the digest list
 * @filename: Digest list file name (can be NULL)
 * @seq_num: Current sequence number
 *
 * This function allocates and initializes a new digest cache.
 *
 * Return: A new digest cache on success, NULL on error.
 */
static struct digest_cache *digest_cache_alloc_init(const char *path_str,
						    const char *filename,
						    u64 seq_num)
{
	struct digest_cache *digest_cache;
	int ret;

	digest_cache = kzalloc_obj(*digest_cache);
	if (!digest_cache)
		return NULL;

	digest_cache->path_str = kasprintf(GFP_KERNEL, "%s%s%s", path_str,
					   (filename) ? "/" : "",
					   (filename) ? filename : "");
	if (!digest_cache->path_str) {
		kfree(digest_cache);
		return NULL;
	}

	refcount_set(&digest_cache->ref_count, 1);
	digest_cache->serial = atomic64_inc_return(&digest_cache_next_serial);
	digest_cache->seq_num = seq_num;
	digest_cache->flags = BIT(INIT_IN_PROGRESS);

	INIT_LIST_HEAD(&digest_cache->htables);
	INIT_LIST_HEAD(&digest_cache->verif_data);
	INIT_LIST_HEAD(&digest_cache->dir_entries);
	spin_lock_init(&digest_cache->lock);
	atomic_set(&digest_cache->dir_entries_added, 0);

	ret = xa_insert(&digest_cache_serials,
			(unsigned long)digest_cache->serial, digest_cache,
			GFP_KERNEL);
	if (ret < 0) {
		pr_debug("Cannot add the digest cache to the serials xarray\n");
		digest_cache_free(digest_cache);
		return NULL;
	}

	pr_debug("New digest cache %s:%llu (ref count: %d)\n",
		 digest_cache->path_str, digest_cache->serial,
		 refcount_read(&digest_cache->ref_count));

	return digest_cache;
}

/**
 * digest_cache_init_wait_check - Init or wait for digest cache initialization
 * @file_user: File descriptor of the inode the digest cache will be used for
 * @digest_list_path: Path structure of the digest list
 * @digest_cache: Digest cache being created
 * @init: Whether the digest cache should be initialized
 *
 * If the @init parameter is true, this function clears the INIT_IN_PROGRESS bit
 * in the digest cache flags and wakes up the waiters. Otherwise, it waits for
 * the INIT_IN_PROGRESS bit to be cleared. Finally, it checks if the initialized
 * digest cache has the INVALID_KEEP or INVALID_CLEAR bits set, and releases the
 * digest cache and returns NULL to the caller if they were.
 *
 * Return: The passed digest cache if valid, NULL otherwise.
 */
static struct digest_cache *
digest_cache_init_wait_check(struct file *file_user,
			     struct path *digest_list_path,
			     struct digest_cache *digest_cache, bool init)
{
	if (!digest_cache)
		return NULL;

	if (!init) {
		pr_debug("Digest cache %s:%llu, waiting for initialization\n",
			 digest_cache->path_str, digest_cache->serial);
		/* Pairs with clear_and_wake_up_bit() in the initializer. */
		if (wait_on_bit(&digest_cache->flags, INIT_IN_PROGRESS,
				TASK_KILLABLE)) {
			digest_cache_put(digest_cache);
			return NULL;
		}
		goto out;
	}

	digest_cache_init(digest_list_path, digest_cache);

	/* Notify initialization complete. */
	clear_and_wake_up_bit(INIT_IN_PROGRESS, &digest_cache->flags);
	pr_debug("Digest cache %s:%llu, initialization completed\n",
		 digest_cache->path_str, digest_cache->serial);
out:
	if (test_bit(INVALID_KEEP, &digest_cache->flags) ||
	    test_bit(INVALID_CLEAR, &digest_cache->flags)) {
		pr_debug("Digest cache %s:%llu is invalid, don't return it\n",
			 digest_cache->path_str, digest_cache->serial);
		digest_cache_put(digest_cache);
		return NULL;
	}

	return digest_cache;
}

/**
 * digest_cache_get_path - Retrieve the digest list path
 * @file_user: File descriptor of the inode the digest cache will be used for
 * @base_path: Path structure of the base digest list path
 * @base_path_str: Path string of the base digest list path
 * @filename: Digest list file name (can be NULL)
 * @digest_list_path: Path structure of the looked up digest list (updated)
 *
 * Retrieve the digest list path from the base path and the digest list
 * filename. Reject requests for files which are the same as the ones the digest
 * cache was requested for, for file names which are not a single path component
 * of the default directory, or for nested directories.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int digest_cache_get_path(struct file *file_user,
				 struct path *base_path,
				 const char *base_path_str,
				 const char *filename,
				 struct path *digest_list_path)
{
	struct inode *inode = d_backing_inode(base_path->dentry);
	struct dentry *dentry;

	if (S_ISDIR(inode->i_mode) && filename) {
		/* We want to lookup exactly a child of the directory. */
		dentry = lookup_one_positive_unlocked(mnt_idmap(base_path->mnt),
						      &QSTR(filename),
						      base_path->dentry);
		if (IS_ERR(dentry)) {
			pr_debug("Cannot find digest list %s/%s\n",
				 base_path_str, filename);
			return PTR_ERR(dentry);
		}

		digest_list_path->dentry = dentry;
		digest_list_path->mnt = mntget(base_path->mnt);
		inode = d_backing_inode(dentry);

		if (!S_ISREG(inode->i_mode)) {
			pr_debug("%s/%s is not a regular file (no support for nested directories)\n",
				 base_path_str, filename);
			goto err_put;
		}
	} else {
		digest_list_path->dentry = base_path->dentry;
		digest_list_path->mnt = base_path->mnt;
		path_get(digest_list_path);
	}

	if (file_inode(file_user) == inode) {
		pr_debug("Cannot request a digest cache for %pd and create the digest cache from it\n",
			 file_dentry(file_user));
		goto err_put;
	}

	return 0;
err_put:
	path_put(digest_list_path);
	digest_list_path->dentry = NULL;
	digest_list_path->mnt = NULL;
	return -EINVAL;
}

/**
 * digest_cache_begin_query - Determine if a digest query may begin
 * @file_user: File descriptor of the inode the digest cache will be used for
 *
 * Allow a query to begin if the request inode is not a digest list inode
 * (identified by checking if it has a digest cache attached to it). Increment
 * the number of in-flight digest lookup requests if the query is allowed.
 *
 * Paired with digest_cache_end_query() and the num_requests check in
 * digest_cache_create(), it ensures that the request inode and digest list
 * inode roles are mutually exclusive and prevents ABBA deadlock scenarios
 * between them if the query is performed under an external lock.
 *
 * Return: The digest cache mark of the request inode if the query is allowed,
 *	   NULL otherwise.
 */
static struct digest_cache_mark *
digest_cache_begin_query(struct file *file_user)
{
	struct digest_cache_mark *dig_mark_user;
	bool query_allowed;

	dig_mark_user = digest_cache_get_mark(file_inode(file_user), true);
	if (unlikely(!dig_mark_user))
		return NULL;

	mutex_lock(&dig_mark_user->dig_mutex);
	query_allowed = !dig_mark_user->dig_owner;
	if (query_allowed)
		dig_mark_user->num_requests++;
	mutex_unlock(&dig_mark_user->dig_mutex);

	if (!query_allowed) {
		digest_cache_put_mark(dig_mark_user);
		return NULL;
	}

	return dig_mark_user;
}

/**
 * digest_cache_end_query - Mark the query end
 * @dig_mark_user: Digest cache mark of the request inode
 *
 * Decrement the number of in-flight digest lookup requests and release the
 * digest cache mark if passed.
 */
static void digest_cache_end_query(struct digest_cache_mark *dig_mark_user)
{
	if (!dig_mark_user)
		return;

	mutex_lock(&dig_mark_user->dig_mutex);
	dig_mark_user->num_requests--;
	mutex_unlock(&dig_mark_user->dig_mutex);
	digest_cache_put_mark(dig_mark_user);
}

/**
 * digest_cache_create - Create a digest cache
 * @file_user: File descriptor of the inode the digest cache will be used for
 * @base_path: Path structure of the base path
 * @base_path_str: Path string of the base path
 * @filename: Digest list file name (can be NULL)
 * @seq_num: Current sequence number
 *
 * This function first calls digest_cache_get_path() to get the inode the
 * digest cache will be created or retrieved from (if it already exists).
 *
 * Then, it calls digest_cache_begin/end_query() to increment/decrement the
 * number of in-flight digest lookup requests in the request inode for the time
 * of the digest cache creation and initialization, if the request inode does
 * not have a digest cache attached to it (is not a digest list inode). This
 * prevents an ABBA deadlock between the request inode and the digest list inode
 * if the digest lookup is done under an external lock.
 *
 * It also checks the number of in-flight digest lookup requests in the digest
 * cache mark of the digest list inode, and refuses to continue if it is greater
 * than zero. If either the request inode or the digest list inode check fails,
 * this function returns NULL.
 *
 * After the checks, if dig_owner exists and has the INVALID_CLEAR flag set,
 * or the digest cache is reset, this function releases and clears it. If
 * dig_owner is NULL in the inode mark, this function creates a new digest cache
 * with reference count set to 1, sets it to dig_owner (consumes the reference)
 * and consequently increments again the digest cache reference count for the
 * reference returned to the caller.
 *
 * Otherwise, it simply increments the reference count of the existing
 * dig_owner for the reference returned to the caller.
 *
 * This function locks/unlocks dig_mutex to protect against concurrent requests
 * to obtain a digest cache from the same inode.
 *
 * Return: A digest cache on success, NULL on error.
 */
struct digest_cache *digest_cache_create(struct file *file_user,
					 struct path *base_path,
					 const char *base_path_str,
					 const char *filename, u64 seq_num)
{
	struct digest_cache *digest_cache = NULL, *new_cache;
	struct digest_cache_mark *dig_mark_user = NULL, *dig_mark;
	struct path digest_list_path;
	struct inode *inode;
	bool init = false;
	int ret;

	ret = digest_cache_get_path(file_user, base_path, base_path_str,
				    filename, &digest_list_path);
	if (ret < 0)
		return NULL;

	inode = d_backing_inode(digest_list_path.dentry);

	dig_mark = digest_cache_get_mark(inode, true);
	if (unlikely(!dig_mark))
		goto out;

	dig_mark_user = digest_cache_begin_query(file_user);
	if (!dig_mark_user)
		goto out_mark;

	/* Serialize check and assignment of dig_owner. */
	mutex_lock(&dig_mark->dig_mutex);
	if (dig_mark->num_requests)
		goto out_unlock;

	if (dig_mark->dig_owner &&
	    (test_bit(INVALID_CLEAR, &dig_mark->dig_owner->flags) ||
	     digest_cache_check_reset(dig_mark->dig_owner, false))) {
		digest_cache_put(dig_mark->dig_owner);
		WRITE_ONCE(dig_mark->dig_owner, NULL);
	}

	if (!dig_mark->dig_owner) {
		/* Ref. count is already 1 for dig_owner. */
		new_cache = digest_cache_alloc_init(base_path_str, filename,
						    seq_num);
		if (!new_cache)
			goto out_unlock;

		/* For quick check of the pointer, without taking dig_mutex. */
		WRITE_ONCE(dig_mark->dig_owner, new_cache);
		init = true;
	}

	/* Increment ref. count for reference returned to the caller. */
	digest_cache = digest_cache_ref(dig_mark->dig_owner);
out_unlock:
	mutex_unlock(&dig_mark->dig_mutex);
out_mark:
	digest_cache_put_mark(dig_mark);

	/* Release the path after digest cache initialization is complete. */
	digest_cache = digest_cache_init_wait_check(file_user,
						    &digest_list_path,
						    digest_cache, init);
out:
	digest_cache_end_query(dig_mark_user);
	path_put(&digest_list_path);
	return digest_cache;
}

/**
 * digest_cache_get - Retrieve digest list file name and request digest cache
 * @file_user: File descriptor of the inode the digest cache will be used for
 *
 * Call digest_cache_new() to obtain a digest cache for regular files, if the
 * file descriptor was not opened by the Integrity Digest Cache, to avoid
 * nesting calls.
 *
 * Return: A digest cache on success, NULL on error.
 */
struct digest_cache *digest_cache_get(struct file *file_user)
{
	if (!S_ISREG(file_inode(file_user)->i_mode) ||
	    digest_cache_managed_file(file_user))
		return NULL;

	return digest_cache_new(file_user);
}
EXPORT_SYMBOL_GPL(digest_cache_get);

/**
 * digest_cache_get_from_serial - Retrieve digest cache from serial
 * @serial: Digest cache serial
 *
 * Obtain a digest_cache structure from its serial with the reference count
 * incremented under the RCU read lock.
 *
 * Return: A digest cache on success, NULL on error.
 */
struct digest_cache *digest_cache_get_from_serial(u64 serial)
{
	struct digest_cache *digest_cache;

	rcu_read_lock();
	digest_cache = xa_load(&digest_cache_serials, (unsigned long)serial);
	/* Truncated index on 32-bit, or cache being freed. */
	if (digest_cache &&
	    (digest_cache->serial != serial ||
	     !digest_cache_ref_not_zero(digest_cache)))
		digest_cache = NULL;
	rcu_read_unlock();

	return digest_cache;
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

	/* Due to kvfree() of the hash tables. */
	might_sleep();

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
 *
 * For dig_owner, also set the RESET bit, to force users to rebuild it,
 * otherwise they will not get notifications on operations on the corresponding
 * digest list.
 */
static void digest_cache_free_mark(struct fsnotify_mark *inode_mark)
{
	struct digest_cache_mark *dig_mark;

	dig_mark = digest_cache_mark_inode(inode_mark);
	digest_cache_result_free(dig_mark);
	mutex_destroy(&dig_mark->dig_mutex);
	if (dig_mark->dig_owner) {
		set_bit(RESET, &dig_mark->dig_owner->flags);
		digest_cache_put(dig_mark->dig_owner);
	}

	kmem_cache_free(digest_cache_mark_cachep, dig_mark);
}

static const struct fsnotify_ops digest_cache_fsnotify_ops = {
	.handle_inode_event = digest_cache_handle_inode_event,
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

	digest_cache_def_path_str = kstrdup(CONFIG_DIGEST_CACHE_DEFAULT_PATH,
					    GFP_KERNEL);
	if (!digest_cache_def_path_str) {
		ret = -ENOMEM;
		goto out_cred;
	}

	ret = digest_cache_sysfs_init();
	if (ret < 0)
		goto out_path;

	digest_cache_group = new_group;
	return 0;
out_path:
	kfree(digest_cache_def_path_str);
	digest_cache_def_path_str = NULL;
out_cred:
	put_cred(digest_cache_cred);
	digest_cache_cred = NULL;
out_group:
	fsnotify_put_group(new_group);
	return ret;
}

module_init(digest_cache_do_init);

MODULE_AUTHOR("Roberto Sassu <roberto.sassu@huawei.com>");
MODULE_DESCRIPTION("Integrity Digest Cache module for digest lookup");
MODULE_LICENSE("Dual MIT/GPL");
