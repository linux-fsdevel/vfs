// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Manage verification data regarding digest lists.
 */

#define pr_fmt(fmt) "digest_cache: "fmt
#include "internal.h"

/**
 * free_verif - Free a digest_cache_verif structure
 * @verif: digest_cache_verif structure
 *
 * Free the space allocated for a digest_cache_verif structure.
 */
static void free_verif(struct digest_cache_verif *verif)
{
	kfree(verif->data);
	kfree(verif->verif_id);
	kfree(verif);
}

/**
 * digest_cache_verif_add - Add digest cache verification data
 * @digest_cache: Digest cache verification data are added to
 * @verif_id: Verifier ID
 * @data: Verification data (opaque)
 * @data_len: Length of @data
 * @flags: Allocation flags
 *
 * This function lets the caller supply verification data for the passed digest
 * cache. Verifier ID must be unique.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int digest_cache_verif_add(struct digest_cache *digest_cache,
				  const char *verif_id, const void *data,
				  size_t data_len, gfp_t flags)
{
	struct digest_cache_verif *new_verif, *verif;
	int ret = -ENOMEM;

	new_verif = kzalloc_obj(*new_verif, flags);
	if (!new_verif)
		goto out;

	new_verif->verif_id = kstrdup(verif_id, flags);
	if (!new_verif->verif_id) {
		free_verif(new_verif);
		goto out;
	}

	new_verif->data = kmemdup(data, data_len, flags);
	if (!new_verif->data) {
		free_verif(new_verif);
		goto out;
	}

	new_verif->data_len = data_len;

	spin_lock(&digest_cache->lock);
	list_for_each_entry(verif, &digest_cache->verif_data, list) {
		if (!strcmp(verif->verif_id, verif_id)) {
			spin_unlock(&digest_cache->lock);
			free_verif(new_verif);
			ret = -EEXIST;
			goto out;
		}
	}

	list_add_tail(&new_verif->list, &digest_cache->verif_data);
	spin_unlock(&digest_cache->lock);
	ret = 0;

	pr_debug("Set verif %s with length %zu for digest cache %s:%llu\n",
		 verif_id, data_len, digest_cache->path_str,
		 digest_cache->serial);
out:
	if (ret < 0)
		pr_debug("Cannot set verification data %s to digest cache %s:%llu\n",
			 verif_id, digest_cache->path_str,
			 digest_cache->serial);

	return ret;
}

/**
 * digest_cache_verif_set - Set digest cache verification data
 * @file: File descriptor of the digest list used to populate digest cache
 * @verif_id: Verifier ID
 * @data: Verification data (opaque)
 * @data_len: Length of @data
 * @flags: Allocation flags
 *
 * This function lets a verifier supply verification data about a digest list
 * being read to populate the digest cache. Verifier ID must be unique.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_verif_set(struct file *file, const char *verif_id,
			   const void *data, size_t data_len, gfp_t flags)
{
	struct digest_cache *digest_cache;

	/* File descriptor not opened by the Integrity Digest Cache. */
	if (!digest_cache_managed_file(file))
		return -EINVAL;

	digest_cache = digest_cache_from_file(file);
	if (!digest_cache)
		return -ENOENT;

	return digest_cache_verif_add(digest_cache, verif_id, data, data_len,
				      flags);
}
EXPORT_SYMBOL_GPL(digest_cache_verif_set);

/**
 * digest_cache_verif_read - Read digest cache verification data
 * @digest_cache_serial: Digest cache serial
 * @verif_id: Verifier ID
 * @buf: Buffer data are copied to (updated)
 * @buf_len: Length of @buf
 * @offset: Requested offset
 *
 * This function reads the verification data previously set by a verifier
 * into the supplied buffer.
 *
 * Return: Amount of bytes read on success, a negative value otherwise.
 */
ssize_t digest_cache_verif_read(u64 digest_cache_serial,
				const char *verif_id, void *buf, size_t buf_len,
				loff_t offset)
{
	struct digest_cache *digest_cache = NULL;
	struct digest_cache_verif *verif;
	ssize_t ret = -ENOENT, to_read = 0;
	size_t verif_data_len = 0;

	if (buf_len > SSIZE_MAX) {
		ret = -E2BIG;
		goto out;
	}

	digest_cache = digest_cache_get_from_serial(digest_cache_serial);
	if (!digest_cache) {
		ret = -ENOENT;
		goto out;
	}

	spin_lock(&digest_cache->lock);
	list_for_each_entry(verif, &digest_cache->verif_data, list) {
		if (!strcmp(verif->verif_id, verif_id)) {
			verif_data_len = verif->data_len;
			if (offset < 0 || (size_t)offset > verif_data_len) {
				ret = -EINVAL;
				break;
			}

			to_read = (ssize_t)min_t(size_t, buf_len,
						 verif_data_len - offset);
			memcpy(buf, verif->data + offset, to_read);
			ret = 0;
			break;
		}
	}
	spin_unlock(&digest_cache->lock);
out:
	ret = (ret < 0) ? ret : to_read;

	pr_debug("Read of %zu bytes at offset %lld (verif: %s, verif length: %zu) for digest cache %s:%llu, ret: %zd\n",
		 buf_len, offset, verif_id, verif_data_len,
		 (digest_cache) ? digest_cache->path_str : "",
		 (digest_cache) ? digest_cache->serial : digest_cache_serial,
		 ret);

	if (digest_cache)
		digest_cache_put(digest_cache);

	return ret;
}
EXPORT_SYMBOL_GPL(digest_cache_verif_read);

/**
 * digest_cache_verif_free - Free all digest_cache_verif structures
 * @digest_cache: Digest cache
 *
 * This function frees the space allocated for all digest_cache_verif
 * structures in the digest cache.
 */
void digest_cache_verif_free(struct digest_cache *digest_cache)
{
	struct digest_cache_verif *p, *q;

	/*
	 * No need to lock, called when nobody else has a reference to the
	 * digest cache.
	 */
	list_for_each_entry_safe(p, q, &digest_cache->verif_data, list) {
		pr_debug("Deleted verif %s from digest cache %s:%llu\n",
			 p->verif_id, digest_cache->path_str,
			 digest_cache->serial);

		list_del(&p->list);
		free_verif(p);
	}
}
