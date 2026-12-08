// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Generate digest lists for testing.
 */

#include <stddef.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <endian.h>
#include <sys/xattr.h>

#include "generators.h"
#include "../../../../include/uapi/linux/hash_info.h"
#include "../../../../include/uapi/linux/xattr.h"
#include "../../../../include/uapi/linux/tlv_digest_list.h"
#include "../../../../include/uapi/linux/tlv_parser.h"

static const enum tlv_digest_types
digest_cache_types_map[DIGEST_CACHE_TYPE__LAST] = {
	[DIGEST_CACHE_TYPE_CONTENT] = TLV_DIGEST_TYPE_CONTENT,
	[DIGEST_CACHE_TYPE_FSVERITY] = TLV_DIGEST_TYPE_FSVERITY,
};

/**
 * get_digests - Get a digest array with each digest containing a seq. number
 * @start_number: Starting number of the sequence
 * @num_numbers: Num of numbers in the sequence
 *
 * This function generates an array of digests containing sequence numbers.
 *
 * Return: An array of digests on success, NULL otherwise.
 */
static struct digest *get_digests(unsigned int start_number,
				  unsigned int num_numbers)
{
	struct digest *digests;
	unsigned int i, val;

	digests = calloc(num_numbers, sizeof(*digests));
	if (!digests)
		return NULL;

	for (i = 0; i < num_numbers; i++) {
		val = start_number + i;
		memcpy(digests[i].d, &val, sizeof(val));
	}

	return digests;
}

/**
 * gen_tlv_list - Generate a tlv digest list
 * @temp_dirfd: Digest lists directory file descriptor
 * @digest_list_filename: Digest list file name
 * @algo: Digest algorithm
 * @digest_type: Digest type
 * @digests: Array of digests to add to the digest list
 * @num_digests: Num of @digests
 * @failure: Tlv digest list failure to inject
 *
 * This function generates a tlv digest list.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int gen_tlv_list(int temp_dirfd, const char *digest_list_filename,
		 enum hash_algo algo, enum digest_cache_types digest_type,
		 struct digest *digests, unsigned int num_digests,
		 enum tlv_failures failure)
{
	unsigned int _num_digests = num_digests;
	uint16_t _algo = htobe16(algo);
	uint16_t _digest_type = htobe16(digest_cache_types_map[digest_type]);
	uint32_t _num_entries = htobe32(_num_digests);
	unsigned int i, digest_len = hash_digest_size[algo];
	unsigned int algo_entries = 1, digest_type_entries = 1;
	unsigned int num_entries_entries = 1;
	ssize_t len;
	int ret, fd;

	struct tlv_entry algo_entry = {
		.field = htobe16(TLV_DIGEST_LIST_ALGO),
		.length = htobe32(sizeof(_algo)),
	};

	struct tlv_entry digest_type_entry = {
		.field = htobe16(TLV_DIGEST_LIST_DIGEST_TYPE),
		.length = htobe32(sizeof(_digest_type)),
	};

	struct tlv_entry num_entries_entry = {
		.field = htobe16(TLV_DIGEST_LIST_NUM_ENTRIES),
		.length = htobe32(sizeof(_num_entries)),
	};

	struct tlv_entry entry_digest = {
		.field = htobe16(TLV_DIGEST_LIST_ENTRY_DIGEST),
		.length = htobe32(digest_len),
	};

	struct tlv_entry entry_entry = {
		.field = htobe16(TLV_DIGEST_LIST_ENTRY),
		.length = htobe32(sizeof(entry_digest) + digest_len),
	};

	switch (failure) {
	case TLV_FAILURE_ALGO_LEN:
		algo_entry.length = htobe32(sizeof(_algo) / 2);
		break;
	case TLV_FAILURE_ALGO_MISMATCH:
		_algo = htobe16(algo - 1);
		break;
	case TLV_FAILURE_NUM_DIGESTS:
		_num_digests = 0;
		break;
	case TLV_FAILURE_DIGEST_TYPE:
		_digest_type = htobe16(TLV_DIGEST_TYPE__LAST);
		break;
	case TLV_FAILURE_DUP_ALGO:
		algo_entries++;
		break;
	case TLV_FAILURE_DUP_DIGEST_TYPE:
		digest_type_entries++;
		break;
	case TLV_FAILURE_DUP_NUM_ENTRIES:
		num_entries_entries++;
		break;
	default:
		break;
	}

	fd = openat(temp_dirfd, digest_list_filename,
		    O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd == -1)
		return -errno;

	ret = -EIO;

	for (i = 0; i < algo_entries; i++) {
		len = write(fd, (uint8_t *)&algo_entry, sizeof(algo_entry));
		if (len != sizeof(algo_entry))
			goto out;

		len = write(fd, (uint8_t *)&_algo, sizeof(_algo));
		if (len != sizeof(_algo))
			goto out;
	}

	for (i = 0; i < digest_type_entries; i++) {
		len = write(fd, (uint8_t *)&digest_type_entry,
			    sizeof(digest_type_entry));
		if (len != sizeof(digest_type_entry))
			goto out;

		len = write(fd, (uint8_t *)&_digest_type, sizeof(_digest_type));
		if (len != sizeof(_digest_type))
			goto out;
	}

	for (i = 0; i < num_entries_entries; i++) {
		len = write(fd, (uint8_t *)&num_entries_entry,
			    sizeof(num_entries_entry));
		if (len != sizeof(num_entries_entry))
			goto out;

		len = write(fd, (uint8_t *)&_num_entries, sizeof(_num_entries));
		if (len != sizeof(_num_entries))
			goto out;
	}

	for (i = 0; i < _num_digests; i++) {
		len = write(fd, (uint8_t *)&entry_entry, sizeof(entry_entry));
		if (len != sizeof(entry_entry))
			goto out;

		len = write(fd, (uint8_t *)&entry_digest, sizeof(entry_digest));
		if (len != sizeof(entry_digest))
			goto out;

		len = write(fd, digests[i].d, digest_len);
		if (len != (ssize_t)digest_len)
			goto out;
	}

	ret = 0;
out:
	close(fd);
	return ret;
}

/**
 * gen_tlv_list_seq - Generate a tlv digest list from sequence numbers
 * @temp_dirfd: Digest lists directory file descriptor
 * @digest_list_filename: Digest list file name
 * @algo: Digest algorithm
 * @digest_type: Digest type
 * @start_number: Starting number of the sequence
 * @num_numbers: Num of numbers in the sequence
 * @failure: Tlv digest list failure to inject
 *
 * This function generates a tlv digest list from sequence numbers.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int gen_tlv_list_seq(int temp_dirfd, const char *digest_list_filename,
		     enum hash_algo algo, enum digest_cache_types digest_type,
		     unsigned int start_number, unsigned int num_numbers,
		     enum tlv_failures failure)
{
	struct digest *digests;
	int ret;

	digests = get_digests(start_number, num_numbers);
	if (!digests)
		return -ENOMEM;

	ret = gen_tlv_list(temp_dirfd, digest_list_filename, algo, digest_type,
			   digests, num_numbers, failure);

	free(digests);
	return ret;
}

/**
 * create_file - Create a file to query with a digest cache
 * @temp_dirfd: Digest lists directory file descriptor
 * @filename: File name
 * @digest_list_filename: Digest list file name
 *
 * This function creates a file and links it to the digest list specified as
 * argument, if any (can be NULL).
 *
 * Return: Zero on success, a negative value otherwise.
 */
int create_file(int temp_dirfd, const char *filename,
		const char *digest_list_filename)
{
	int ret = 0, fd;

	fd = openat(temp_dirfd, filename, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd == -1)
		return -errno;

	if (!digest_list_filename)
		goto out;

	ret = fsetxattr(fd, XATTR_NAME_DIGEST_LIST, digest_list_filename,
			strlen(digest_list_filename) + 1, 0);
	if (ret == -1)
		ret = -errno;
out:
	close(fd);
	return ret;
}
