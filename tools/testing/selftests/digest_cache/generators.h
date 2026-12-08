/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Header of generators.c.
 */

#include "common.h"
#include "common_user.h"

/**
 * struct digest - Structure containing a digest
 * @d: Digest value
 *
 * This structure contains a fixed-length digest value.
 */
struct digest {
	uint8_t d[MAX_DIGEST_SIZE];
};

/**
 * enum digest_cache_types - Type of digest in a digest cache
 * @DIGEST_CACHE_TYPE_CONTENT: Digest of the file content
 * @DIGEST_CACHE_TYPE_FSVERITY: fsverity file digest
 *
 * This enumerator contains the type of digests stored in a digest cache.
 */
enum digest_cache_types {
	DIGEST_CACHE_TYPE_CONTENT,
	DIGEST_CACHE_TYPE_FSVERITY,
	DIGEST_CACHE_TYPE__LAST
};

int gen_tlv_list(int temp_dirfd, const char *digest_list_filename,
		 enum hash_algo algo, enum digest_cache_types digest_type,
		 struct digest *digests, unsigned int num_digests,
		 enum tlv_failures failure);
int gen_tlv_list_seq(int temp_dirfd, const char *digest_list_filename,
		     enum hash_algo algo, enum digest_cache_types digest_type,
		     unsigned int start_number, unsigned int num_numbers,
		     enum tlv_failures failure);
int create_file(int temp_dirfd, const char *filename,
		const char *digest_list_filename);
