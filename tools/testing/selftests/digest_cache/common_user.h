/* SPDX-License-Identifier: GPL-2.0 */
/* Header of common_user.c. */

#include <linux/types.h>
#include <stddef.h>
#include <stdint.h>

#include "../../../../include/uapi/linux/hash_info.h"
#include "common.h"

#define MD5_DIGEST_SIZE 16
#define SHA1_DIGEST_SIZE 20
#define RMD160_DIGEST_SIZE 20
#define SHA256_DIGEST_SIZE 32
#define SHA384_DIGEST_SIZE 48
#define SHA512_DIGEST_SIZE 64
#define SHA224_DIGEST_SIZE 28
#define RMD128_DIGEST_SIZE 16
#define RMD256_DIGEST_SIZE 32
#define RMD320_DIGEST_SIZE 40
#define WP256_DIGEST_SIZE 32
#define WP384_DIGEST_SIZE 48
#define WP512_DIGEST_SIZE 64
#define TGR128_DIGEST_SIZE 16
#define TGR160_DIGEST_SIZE 20
#define TGR192_DIGEST_SIZE 24
#define SM3256_DIGEST_SIZE 32
#define STREEBOG256_DIGEST_SIZE 32
#define STREEBOG512_DIGEST_SIZE 64
#define SHA3_224_DIGEST_SIZE	(224 / 8)
#define SHA3_256_DIGEST_SIZE	(256 / 8)
#define SHA3_384_DIGEST_SIZE	(384 / 8)
#define SHA3_512_DIGEST_SIZE	(512 / 8)

#define HEX_PER_BYTE 2U

char *bin2hex(char *dst, const void *src, size_t count);
extern const char *const hash_algo_name[HASH_ALGO__LAST];
extern const int hash_digest_size[HASH_ALGO__LAST];
