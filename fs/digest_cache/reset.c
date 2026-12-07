// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Reset digest cache on digest lists/directory modifications.
 */

#define pr_fmt(fmt) "digest_cache: "fmt
#include <linux/namei.h>

#include "internal.h"

static const struct digest_cache_ev_info digest_cache_events[] = {
	DIG_EV_INFO(FS_MODIFY), DIG_EV_INFO(FS_ATTRIB), DIG_EV_INFO(FS_OPEN),
	DIG_EV_INFO(FS_MOVE_SELF), DIG_EV_INFO(FS_DELETE_SELF),
	DIG_EV_INFO(FS_CREATE), DIG_EV_INFO(FS_DELETE),
	DIG_EV_INFO(FS_MOVED_FROM), DIG_EV_INFO(FS_MOVED_TO),
	DIG_EV_INFO(FS_EVENT_ON_CHILD)
};

/**
 * digest_cache_event_str - Print a string of the inode mark event
 * @mask: Event mask
 * @buf: Buffer the string is written to
 * @buf_len: Length of @buf
 *
 * This function writes in the passed buffer a string of the event, taken from
 * the digest_cache_events array.
 *
 * Return: The passed buffer.
 */
static const char *digest_cache_event_str(u32 mask, char *buf, size_t buf_len)
{
	size_t n = 0, i;

	buf[0] = '\0';
	for (i = 0; i < ARRAY_SIZE(digest_cache_events); i++)
		if (mask & digest_cache_events[i].bit)
			n += scnprintf(buf + n, buf_len - n, "%s%s",
				       (n) ? "|" : "",
				       digest_cache_events[i].name);
	return buf;
}

/**
 * digest_cache_handle_inode_event - Handle an inode mark event
 * @mark: Inode mark
 * @mask: Event mask
 * @inode: Inode for which the event is generated
 * @dir: Parent directory of @inode
 * @file_name: File name (can be NULL)
 * @cookie: Event cookie
 *
 * This function attempts to find the digest cache mark from the inode mark and
 * to set the RESET bit in dig_owner, if found in the digest cache mark. For
 * the open event, RESET is done only if there is a write (and digest cache
 * can be recreated only when all the writers are gone or kernel_read_file()
 * returns an error).
 *
 * Return immediately if the event is not FS_ATTRIB and the inode is a request
 * inode (for which only set/removexattr events are relevant).
 *
 * This function also clears DIG_PREFETCH_ENABLED and DIG_PREFETCH_CHECKED on
 * the FS_ATTRIB event of the digest list directory.
 *
 * Return: Zero.
 */
int digest_cache_handle_inode_event(struct fsnotify_mark *mark, u32 mask,
				    struct inode *inode, struct inode *dir,
				    const struct qstr *file_name, u32 cookie)
{
	struct digest_cache_mark *dig_mark =
		container_of(mark, struct digest_cache_mark, mark);
	char evbuf[DIG_EV_INFO_BUF_LEN];
	const char *file_name_str = (file_name) ?
				    (const char *)file_name->name :
				    DIG_EV_INFO_NAME_SELF;
	unsigned int file_name_len = (file_name) ? file_name->len :
				     (sizeof(DIG_EV_INFO_NAME_SELF) - 1);

	if (mask & FS_OPEN && !inode_is_open_for_write(inode))
		return 0;

	if (!(mask & FS_ATTRIB) && !READ_ONCE(dig_mark->dig_owner))
		return 0;

	mutex_lock(&dig_mark->dig_mutex);
	if (dig_mark->dig_owner &&
	    !test_and_set_bit(RESET, &dig_mark->dig_owner->flags)) {
		pr_debug("Resetting %.*s, reason: %s\n", (int)file_name_len,
			 file_name_str, digest_cache_event_str(mask, evbuf,
							       sizeof(evbuf)));
	}

	/* trusted.digest_cache.prefetch may have changed, force new check. */
	if ((mask & FS_ATTRIB) && !(mask & FS_EVENT_ON_CHILD)) {
		if (S_ISDIR(inode->i_mode)) {
			dig_mark->flags &= ~(BIT(DIG_PREFETCH_ENABLED) |
					     BIT(DIG_PREFETCH_CHECKED));
		} else {
			/* trusted.digest_cache.list may have changed. */
			digest_cache_result_changed(file_name_str,
						    file_name_len, dig_mark);
		}
	}
	mutex_unlock(&dig_mark->dig_mutex);

	return 0;
}

/**
 * digest_cache_check_path - Check if a digest cache is connected to its path
 * @digest_cache: Digest cache to check
 *
 * This function resolves the digest cache path string into the inode and checks
 * if the passed digest cache is the same as the digest cache attached to that
 * inode.
 *
 * Return: True if the digest cache is still connected to the inode the digest
 *         cache path resolves to, false otherwise.
 */
static bool digest_cache_check_path(struct digest_cache *digest_cache)
{
	struct digest_cache_mark *dig_mark;
	struct path digest_list_path;
	struct inode *inode;
	bool match = false;
	int ret;

	scoped_with_init_fs()
		ret = kern_path(digest_cache->path_str, 0, &digest_list_path);
	if (ret < 0) {
		pr_debug("Cannot find path %s\n", digest_cache->path_str);
		return false;
	}

	inode = d_backing_inode(digest_list_path.dentry);

	dig_mark = digest_cache_get_mark(inode, false);
	if (unlikely(!dig_mark)) {
		path_put(&digest_list_path);
		return false;
	}

	match = (READ_ONCE(dig_mark->dig_owner) == digest_cache);
	digest_cache_put_mark(dig_mark);
	path_put(&digest_list_path);
	return match;
}

/**
 * digest_cache_check_reset - Check if a digest cache must be reset
 * @digest_cache: Digest cache to check
 * @check_path: Whether or not to check if digest cache is connected to its path
 *
 * This function tests the RESET bit to determine if the current digest cache
 * must be reset. It also checks if the digest cache is outdated (the default
 * path changed, or all digest caches are reset) and, optionally, if the digest
 * cache is still connected to its path.
 *
 * Return: True if a reset occurred in the digest cache, false otherwise.
 */
bool digest_cache_check_reset(struct digest_cache *digest_cache,
			      bool check_path)
{
	u64 seq_num;

	if (!digest_cache)
		return false;

	if (test_bit(RESET, &digest_cache->flags)) {
		pr_debug("Digest cache %s:%llu, found RESET\n",
			 digest_cache->path_str, digest_cache->serial);
		return true;
	}

	seq_num = atomic64_read(&digest_cache_seq_num);

	if (digest_cache->seq_num != seq_num) {
		pr_debug("Digest cache %s:%llu seq num mismatch (found: %llu, current: %llu)\n",
			 digest_cache->path_str, digest_cache->serial,
			 digest_cache->seq_num, seq_num);
		set_bit(RESET, &digest_cache->flags);
		return true;
	}

	if (check_path && !digest_cache_check_path(digest_cache)) {
		pr_debug("Digest cache %s:%llu not connected to its path\n",
			 digest_cache->path_str, digest_cache->serial);
		set_bit(RESET, &digest_cache->flags);
		return true;
	}

	pr_debug("Digest cache %s:%llu, no RESET\n", digest_cache->path_str,
		 digest_cache->serial);
	return false;
}

/**
 * digest_cache_reset_all - Reset all digest caches
 *
 * This function resets all the digest caches by bumping the global digest
 * cache sequence number, under digest_cache_change_sem in write mode. It must
 * be called after the change requiring the reset is visible (e.g. after a new
 * security policy is active), so that the digest caches created after the
 * reset observe the change.
 */
void digest_cache_reset_all(void)
{
	u64 seq_num;

	down_write(&digest_cache_change_sem);
	seq_num = atomic64_inc_return(&digest_cache_seq_num);
	up_write(&digest_cache_change_sem);

	pr_debug("Reset all digest caches, new seq num %llu\n", seq_num);
}
EXPORT_SYMBOL_GPL(digest_cache_reset_all);
