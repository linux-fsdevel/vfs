/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Header of common.c.
 */

#ifndef _COMMON_H
#define _COMMON_H
#include <linux/types.h>

#define MAX_DIGEST_SIZE 64

#define FOR_EACH_COMMAND(CMD)			\
	CMD(DIGEST_CACHE_GET)			\
	CMD(DIGEST_CACHE_LOOKUP_DIGEST_NORETRY)	\
	CMD(DIGEST_CACHE_PUT)			\
	CMD(DIGEST_CACHE_LOOKUP_DIGEST)		\
	CMD(DIGEST_CACHE_LOOKUP_REVALIDATE)	\
	CMD(DIGEST_CACHE_ENABLE_VERIF)		\
	CMD(DIGEST_CACHE_DISABLE_VERIF)		\
	CMD(DIGEST_CACHE_SET_VERIF)		\
	CMD(DIGEST_CACHE_GET_PUT)

#define GENERATE_DIGEST_CACHE_ENUM(arg) arg,
#define GENERATE_DIGEST_CACHE_STRING(arg) #arg,

/**
 * enum commands - Debug commands
 * @DIGEST_CACHE_GET: Get a digest cache
 * @DIGEST_CACHE_LOOKUP_DIGEST_NORETRY: Lookup a digest and get serial
 * @DIGEST_CACHE_PUT: Put digest cache
 * @DIGEST_CACHE_LOOKUP_DIGEST: Lookup a digest and handle -EAGAIN
 * @DIGEST_CACHE_LOOKUP_REVALIDATE: Revalidate a lookup result
 * @DIGEST_CACHE_ENABLE_VERIF: Enable a verifier
 * @DIGEST_CACHE_DISABLE_VERIF: Disable a verifier
 * @DIGEST_CACHE_SET_VERIF: Set verifier to read the output from
 * @DIGEST_CACHE_GET_PUT: Do a sequence of digest cache get and put
 *
 * This enumerator contains the commands that can be sent to the debugging
 * interface.
 */
enum commands {
	FOR_EACH_COMMAND(GENERATE_DIGEST_CACHE_ENUM)
	DIGEST_CACHE__LAST
};

#define FOR_EACH_VERIF(VERIF)	\
	VERIF(VERIF_FILENAME)	\
	VERIF(VERIF_NUMBER)	\
	VERIF(VERIF_PREFETCH)

/**
 * enum VERIFS - Digest cache verifiers
 * @VERIF_FILENAME: Attaches the digest list file name to the digest cache
 * @VERIF_NUMBER: Attaches the digest list seq num suffix to the digest cache
 * @VERIF_PREFETCH: Stores the file names of the digest lists read in a buffer
 *
 * This enumerator contains the verifiers evaluating the digest list used to
 * create a digest cache.
 */
enum VERIFS {
	FOR_EACH_VERIF(GENERATE_DIGEST_CACHE_ENUM)
	VERIF__LAST
};

/**
 * enum tlv_failures - TLV failure to inject
 * @TLV_NO_FAILURE: No failure
 * @TLV_FAILURE_ALGO_LEN: Wrong length of algorithm field
 * @TLV_FAILURE_ALGO_MISMATCH: Mismatch between algorithm and digests
 * @TLV_FAILURE_NUM_DIGESTS: Mismatch between number of digests and TLV entries
 * @TLV_FAILURE_DIGEST_TYPE: Invalid digest type
 * @TLV_FAILURE_DUP_ALGO: Duplicate TLV_DIGEST_LIST_ALGO record
 * @TLV_FAILURE_DUP_DIGEST_TYPE: Duplicate TLV_DIGEST_LIST_DIGEST_TYPE record
 * @TLV_FAILURE_DUP_NUM_ENTRIES: Duplicate TLV_DIGEST_LIST_NUM_ENTRIES record
 * @TLV_FAILURE__LAST: Last
 *
 * This enumerator contains the failures to inject during the generation of
 * a tlv digest list.
 */
enum tlv_failures {
	TLV_NO_FAILURE,
	TLV_FAILURE_ALGO_LEN,
	TLV_FAILURE_ALGO_MISMATCH,
	TLV_FAILURE_NUM_DIGESTS,
	TLV_FAILURE_DIGEST_TYPE,
	TLV_FAILURE_DUP_ALGO,
	TLV_FAILURE_DUP_DIGEST_TYPE,
	TLV_FAILURE_DUP_NUM_ENTRIES,
	TLV_FAILURE__LAST
};

/**
 * enum file_changes - File changes to perform
 * @FILE_WRITE: Write a file
 * @FILE_TRUNCATE: Truncate a file from the path
 * @FILE_FTRUNCATE: Truncate a file from the file descriptor
 * @FILE_UNLINK: Unlink a file
 * @FILE_RENAME: Rename a file
 * @FILE_SETXATTR: Set trusted.digest_cache.list xattr
 * @FILE_REMOVEXATTR: Remove trusted.digest_cache.list xattr
 * @FILE_CHANGE__LAST: Last
 *
 * This enumerator contains the type of file changes to perform when testing
 * digest cache reset.
 */
enum file_changes {
	FILE_WRITE,
	FILE_TRUNCATE,
	FILE_FTRUNCATE,
	FILE_UNLINK,
	FILE_RENAME,
	FILE_SETXATTR,
	FILE_REMOVEXATTR,
	FILE_CHANGE__LAST
};

/**
 * enum revalidate_changes - Revalidate changes to perform
 * @REVALIDATE_NO_CHANGE: No change
 * @REVALIDATE_SETXATTR: Set trusted.digest_cache.list xattr
 * @REVALIDATE_REMOVEXATTR: Remove trusted.digest_cache.list xattr
 * @REVALIDATE_NEW_DIR_ENTRY: Add new directory entry
 * @REVALIDATE_RESET: Reset digest cache
 * @REVALIDATE_CHMOD: Change file attribute
 * @REVALIDATE__LAST: Last
 *
 * This enumerator contains the type of changes to do before revalidating a
 * digest lookup result.
 */
enum revalidate_changes {
	REVALIDATE_NO_CHANGE,
	REVALIDATE_SETXATTR,
	REVALIDATE_REMOVEXATTR,
	REVALIDATE_NEW_DIR_ENTRY,
	REVALIDATE_RESET,
	REVALIDATE_CHMOD,
	REVALIDATE__LAST
};

extern const char *const commands_str[DIGEST_CACHE__LAST];
extern const char *const verifs_str[VERIF__LAST];

#endif /* _COMMON_H */
