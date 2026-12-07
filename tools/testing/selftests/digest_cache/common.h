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

extern const char *const commands_str[DIGEST_CACHE__LAST];
extern const char *const verifs_str[VERIF__LAST];

#endif /* _COMMON_H */
