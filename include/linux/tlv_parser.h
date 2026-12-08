/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Header file of TLV parser.
 */

#ifndef _LINUX_TLV_PARSER_H
#define _LINUX_TLV_PARSER_H

#include <uapi/linux/tlv_parser.h>

/**
 * typedef tlv_callback - Callback after parsing TLV entry
 * @callback_data: Opaque data to supply to the callback function
 * @field: Field identifier
 * @field_data: Field data
 * @field_len: Length of @field_data
 *
 * This callback is invoked after a TLV entry is parsed.
 *
 * Return: Zero on success, a negative value on error causing the whole parsing
 *         to halt.
 */
typedef int (*tlv_callback)(void *callback_data, u16 field,
			    const u8 *field_data, u32 field_len);

int tlv_parse(tlv_callback callback, void *callback_data, const u8 *data,
	      size_t data_len);

#endif /* _LINUX_TLV_PARSER_H */
