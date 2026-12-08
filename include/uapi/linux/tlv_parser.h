/* SPDX-License-Identifier: ((GPL-2.0 WITH Linux-syscall-note) OR MIT) */
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the user space interface for the TLV parser. User space tools can
 * include <linux/tlv_parser.h> to generate and parse this structure.
 */

#ifndef _UAPI_LINUX_TLV_PARSER_H
#define _UAPI_LINUX_TLV_PARSER_H

#include <linux/types.h>

/*
 * TLV format:
 *
 * +-----------------+---------------+------------------+
 * | field1 (__be16) | len1 (__be32) | value1 (u8 len1) |
 * +-----------------+---------------+------------------+
 * |       ...       |      ...      |       ...        |
 * +-----------------+---------------+------------------+
 * | fieldN (__be16) | lenN (__be32) | valueN (u8 lenN) |
 * +-----------------+---------------+------------------+
 */

/**
 * struct tlv_entry - Entry of TLV format
 * @field: Field identifier
 * @length: Data length
 * @data: Data
 *
 * This structure represents an entry of the TLV format.
 */
struct tlv_entry {
	__be16 field;
	__be32 length;
	__u8 data[];
} __attribute__((packed));

#endif /* _UAPI_LINUX_TLV_PARSER_H */
