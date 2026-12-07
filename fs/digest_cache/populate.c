// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the code to populate a digest cache.
 */

#define pr_fmt(fmt) "digest_cache: "fmt
#include <linux/vmalloc.h>
#include <linux/xarray.h>
#include <linux/kernel_read_file.h>

#include "internal.h"

static DEFINE_XARRAY(digest_cache_files);

/**
 * digest_cache_from_file - Obtain the digest cache being created from file desc
 * @file: File descriptor of the digest list
 *
 * This function returns the digest cache keyed by the file descriptor pointer
 * value. There is no risk of pointer reuse because the xarray entry remains
 * in the xarray only while the file descriptor is still referenced. Also, no
 * digest cache reference is taken since the one from digest_cache_populate()
 * is valid while the entry is in the xarray.
 *
 * Return: The digest cache keyed by the file descriptor on success,
 *	   NULL otherwise.
 */
struct digest_cache *digest_cache_from_file(struct file *file)
{
	return xa_load(&digest_cache_files, (unsigned long)file);
}

/**
 * digest_cache_read_digest_list - Read a digest list
 * @work: Work structure
 *
 * This function is invoked by schedule_work() to read a digest list.
 *
 * It does not return a value, but stores the result in the passed structure.
 */
static void digest_cache_read_digest_list(struct work_struct *work)
{
	struct digest_cache_read_work *w;

	w = container_of(work, struct digest_cache_read_work, work);

	w->ret = kernel_read_file(w->file, 0, &w->data, INT_MAX, NULL,
				  READING_DIGEST_LIST);
}

/**
 * digest_cache_populate - Populate a digest cache from a digest list
 * @digest_list_path: Path structure of the digest list
 * @digest_cache: Digest cache
 *
 * This function opens the digest list for reading it, and adds the file
 * descriptor/digest cache pair to an xarray so that the latter can be
 * retrieved from the former (during the security hook kernel_post_read_file).
 *
 * There is no need to take a new digest cache reference because the passed
 * one does not go away while this function is executed, and the xarray entry
 * is added/deleted here.
 *
 * Then, this function schedules a work to read the digest list and, once the
 * work is done, it removes the xarray entry, calls digest_cache_strip_modsig()
 * to strip a module-style appended signature and
 * digest_cache_parse_digest_list() for extracting and adding digests to the
 * digest cache.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_populate(struct path *digest_list_path,
			  struct digest_cache *digest_cache)
{
	struct digest_cache_read_work w;
	struct file *file;
	void *data;
	size_t data_len;
	int ret;

	file = kernel_file_open(digest_list_path, O_RDONLY, digest_cache_cred);
	if (IS_ERR(file)) {
		pr_debug("Unable to open digest list %s, ret: %ld\n",
			 digest_cache->path_str, PTR_ERR(file));
		return PTR_ERR(file);
	}

	ret = xa_err(xa_store(&digest_cache_files, (unsigned long)file,
			      digest_cache, GFP_KERNEL));
	if (ret < 0) {
		pr_debug("Cannot cache file descriptor of digest list %s, ret: %d\n",
			 digest_cache->path_str, ret);
		fput(file);
		return ret;
	}

	w.data = NULL;
	w.file = file;
	INIT_WORK_ONSTACK(&w.work, digest_cache_read_digest_list);

	queue_work(system_dfl_wq, &w.work);
	flush_work(&w.work);
	destroy_work_on_stack(&w.work);

	xa_erase(&digest_cache_files, (unsigned long)file);
	fput(file);

	ret = w.ret;
	data = w.data;

	if (ret < 0) {
		pr_debug("Unable to read digest list %s, ret: %d\n",
			 digest_cache->path_str, ret);
		return ret;
	}

	data_len = digest_cache_strip_modsig(data, ret);

	/* Digest list parsers initialize the hash table and add the digests. */
	ret = digest_cache_parse_digest_list(digest_cache, data, data_len);
	if (ret < 0)
		pr_debug("Error parsing digest list %s, ret: %d\n",
			 digest_cache->path_str, ret);

	vfree(data);
	return ret;
}
