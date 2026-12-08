/* SPDX-License-Identifier: ((GPL-2.0 WITH Linux-syscall-note) OR MIT) */
/*
 * Copyright (C) 2017-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Export definitions of the tlv digest list.
 */

#ifndef _UAPI_LINUX_TLV_DIGEST_LIST_H
#define _UAPI_LINUX_TLV_DIGEST_LIST_H

#include <linux/types.h>

/**
 * enum tlv_digest_list_fields - TLV digest list fields
 * @TLV_DIGEST_LIST_ALGO: Digest algorithm
 * @TLV_DIGEST_LIST_NUM_ENTRIES: Number of TLV_DIGEST_LIST_ENTRY records
 * @TLV_DIGEST_LIST_ENTRY: Digest list entry record
 * @TLV_DIGEST_LIST_DIGEST_TYPE: Type of digest
 * @TLV_DIGEST_LIST_FIELD__LAST: Last element
 *
 * Enumerates the digest list fields.
 */
enum tlv_digest_list_fields {
	TLV_DIGEST_LIST_ALGO,
	TLV_DIGEST_LIST_NUM_ENTRIES,
	TLV_DIGEST_LIST_ENTRY,
	TLV_DIGEST_LIST_DIGEST_TYPE,
	TLV_DIGEST_LIST_FIELD__LAST
};

/**
 * enum tlv_digest_list_entry_fields - TLV_DIGEST_LIST_ENTRY fields
 * @TLV_DIGEST_LIST_ENTRY_DIGEST: File digest
 * @TLV_DIGEST_LIST_ENTRY_PATH: File path
 * @TLV_DIGEST_LIST_ENTRY_FIELD__LAST: Last element
 *
 * Enumerates the TLV_DIGEST_LIST_ENTRY fields.
 */
enum tlv_digest_list_entry_fields {
	TLV_DIGEST_LIST_ENTRY_DIGEST,
	TLV_DIGEST_LIST_ENTRY_PATH,
	TLV_DIGEST_LIST_ENTRY_FIELD__LAST
};

/**
 * enum tlv_digest_types - Digest types
 * @TLV_DIGEST_TYPE_CONTENT: Digest of the file content
 * @TLV_DIGEST_TYPE_FSVERITY: fsverity file digest
 * @TLV_DIGEST_TYPE__LAST: Last element
 *
 * Enumerates the type of digests (written as big endian in
 * TLV_DIGEST_LIST_DIGEST_TYPE).
 */
enum tlv_digest_types {
	TLV_DIGEST_TYPE_CONTENT,
	TLV_DIGEST_TYPE_FSVERITY,
	TLV_DIGEST_TYPE__LAST
};

#endif /* _UAPI_LINUX_TLV_DIGEST_LIST_H */
