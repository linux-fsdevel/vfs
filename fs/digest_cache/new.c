// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the digest cache retrieval code of the Integrity Digest Cache.
 */

#define pr_fmt(fmt) "digest_cache: "fmt

#include <linux/namei.h>
#include <linux/xattr.h>
#include "internal.h"

/**
 * digest_cache_prefetch_is_enabled - Verify if prefetching is enabled for dir
 * @digest_list_path: Path structure of the digest list directory
 * @path_str: Path string of the digest list directory
 *
 * This function verifies under the dig_mutex lock whether or not digest list
 * prefetching is enabled for the default directory. If the DIG_PREFETCH_CHECKED
 * bit is not set, this function reads the trusted.digest_cache.prefetch xattr
 * and sets the DIG_PREFETCH_ENABLED bit if the value is '1'.
 *
 * Then, in either case, this function tests the DIG_PREFETCH_ENABLED bit and
 * returns the result to the caller.
 *
 * Return: True if prefetching is enabled, false otherwise.
 */
bool digest_cache_prefetch_is_enabled(struct path *digest_list_path,
				      const char *path_str)
{
	struct digest_cache_mark *dig_mark;
	char prefetch_value;
	struct inode *inode;
	bool is_enabled;
	int ret;

	inode = d_backing_inode(digest_list_path->dentry);
	if (!S_ISDIR(inode->i_mode))
		return false;

	dig_mark = digest_cache_get_mark(inode, true);
	if (unlikely(!dig_mark))
		return false;

	/*
	 * __vfs_getxattr() is called without i_rwsem (per VFS doc), so
	 * dig_mutex can be held here without inverting with callers that hold
	 * i_rwsem and take dig_mutex (e.g. fsnotify event handlers).
	 */
	mutex_lock(&dig_mark->dig_mutex);
	if (dig_mark->flags & BIT(DIG_PREFETCH_CHECKED))
		goto out;

	ret = __vfs_getxattr(digest_list_path->dentry, inode,
			     XATTR_NAME_DIG_PREFETCH, &prefetch_value,
			     sizeof(prefetch_value));
	if (ret == sizeof(prefetch_value) && prefetch_value == '1') {
		pr_debug("Prefetching has been enabled for directory %s\n",
			 path_str);
		dig_mark->flags |= BIT(DIG_PREFETCH_ENABLED);
	}

	dig_mark->flags |= BIT(DIG_PREFETCH_CHECKED);
out:
	is_enabled = (dig_mark->flags & BIT(DIG_PREFETCH_ENABLED));
	mutex_unlock(&dig_mark->dig_mutex);
	digest_cache_put_mark(dig_mark);
	return is_enabled;
}

/**
 * digest_cache_prefetch_disable - Disable prefetching for dir
 * @digest_list_path: Path structure of the digest list directory
 * @path_str: Path string of the digest list directory
 *
 * This function clears the DIG_PREFETCH_ENABLED bit under the dig_mutex lock,
 * to disable prefetching.
 */
void digest_cache_prefetch_disable(struct path *digest_list_path,
				   const char *path_str)
{
	struct digest_cache_mark *dig_mark;
	struct inode *inode;

	inode = d_backing_inode(digest_list_path->dentry);
	if (!S_ISDIR(inode->i_mode))
		return;

	dig_mark = digest_cache_get_mark(inode, false);
	if (!dig_mark)
		return;

	mutex_lock(&dig_mark->dig_mutex);
	if (dig_mark->flags & BIT(DIG_PREFETCH_ENABLED)) {
		pr_debug("Prefetching has been disabled for directory %s\n",
			 path_str);
		dig_mark->flags &= ~BIT(DIG_PREFETCH_ENABLED);
	}
	mutex_unlock(&dig_mark->dig_mutex);

	digest_cache_put_mark(dig_mark);
}

/**
 * digest_cache_new - Retrieve digest list file name and request digest cache
 * @file_user: File descriptor of the inode the digest cache will be used for
 *
 * This function locates the default path. If it is a file, it directly creates
 * a digest cache from it. Otherwise, it reads the digest list file name from
 * the trusted.digest_cache.list xattr and requests the creation of a digest
 * cache with that file name. If trusted.digest_cache.list is empty or not
 * found, this function requests the creation of a digest cache on the default
 * directory.
 *
 * Before creating a digest list, this function calls
 * digest_cache_prefetch_is_enabled() to check if prefetching has been
 * requested on the parent directory.
 *
 * If prefetching has been requested, this function creates the digest cache
 * through the intermediate function digest_cache_dir_lookup_filename(), which
 * iterates over the default directory, creates and pins the digest caches of
 * the directory entries until the desired file name is found, and returns a
 * reference of the matching one. If it fails, it calls digest_cache_create()
 * to create the digest cache directly.
 *
 * Return: A digest cache on success, NULL on error.
 */
struct digest_cache *digest_cache_new(struct file *file_user)
{
	char digest_list_filename[NAME_MAX + 1] = {0};
	struct digest_cache *digest_cache = NULL;
	struct inode *default_inode;
	struct dentry *dentry_user;
	struct path default_path;
	char *def_path_str;
	u64 seq_num;
	int ret;

	/* All the changes must be done under down_write() for consistency. */
	down_read(&digest_cache_change_sem);
	def_path_str = kstrdup(digest_cache_def_path_str, GFP_KERNEL);
	seq_num = atomic64_read(&digest_cache_seq_num);
	up_read(&digest_cache_change_sem);

	if (!def_path_str)
		return NULL;

	scoped_with_init_fs()
		ret = kern_path(def_path_str, 0, &default_path);
	if (ret < 0) {
		pr_debug("Cannot find path %s\n", def_path_str);
		kfree(def_path_str);
		return NULL;
	}

	default_inode = d_backing_inode(default_path.dentry);
	if (!S_ISREG(default_inode->i_mode) &&
	    !S_ISDIR(default_inode->i_mode)) {
		pr_debug("Default path %s must be either a file or a directory\n",
			 def_path_str);
		goto out;
	}

	/* The default path is a file, no need to get xattr. */
	if (S_ISREG(default_inode->i_mode)) {
		pr_debug("Default path %s is a file, not reading %s xattr\n",
			 def_path_str, XATTR_NAME_DIGEST_LIST);
		goto create;
	}

	dentry_user = file_dentry(file_user);

	ret = __vfs_getxattr(dentry_user, d_backing_inode(dentry_user),
			     XATTR_NAME_DIGEST_LIST, digest_list_filename,
			     sizeof(digest_list_filename) - 1);
	if (ret <= 0) {
		if (ret && ret != -ENODATA && ret != -EOPNOTSUPP) {
			pr_debug("Cannot get %s xattr from file %pd, ret: %d\n",
				 XATTR_NAME_DIGEST_LIST, dentry_user, ret);
			goto out;
		}

		digest_list_filename[0] = '\0';

		pr_debug("Digest list file name not found for file %pd, using %s\n",
			 dentry_user, def_path_str);
		goto create;
	}

	pr_debug("Found %s xattr in %pd, default path: %s, digest list: %s\n",
		 XATTR_NAME_DIGEST_LIST, dentry_user, def_path_str,
		 digest_list_filename[0] != '\0' ? digest_list_filename : NULL);
create:
	if (digest_list_filename[0] != '\0' &&
	    digest_cache_prefetch_is_enabled(&default_path, def_path_str)) {
		digest_cache = digest_cache_dir_lookup_filename(file_user,
						&default_path, def_path_str,
						digest_list_filename, seq_num);
		if (digest_cache)
			goto out;
	}

	digest_cache = digest_cache_create(file_user, &default_path,
					   def_path_str,
					   digest_list_filename[0] != '\0' ?
					   digest_list_filename : NULL,
					   seq_num);
out:
	path_put(&default_path);
	kfree(def_path_str);
	return digest_cache;
}
