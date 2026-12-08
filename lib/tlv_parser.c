// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the TLV parser.
 */

#define pr_fmt(fmt) "tlv_parser: "fmt
#include <linux/kernel.h>
#include <linux/export.h>
#include <linux/string.h>
#include <linux/tlv_parser.h>

/**
 * tlv_parse - Parse TLV data
 * @callback: Callback function to call to parse the entries
 * @callback_data: Opaque data to supply to the callback function
 * @data: Data to parse
 * @data_len: Length of @data
 *
 * Parse the TLV data format and call the supplied callback function for each
 * entry, passing also the opaque data pointer. The callback function decides
 * how to process data depending on the field.
 *
 * A callback error halts the whole parsing. Also, empty fields (with zero
 * length) are accepted, so callback implementers must not read past the end of
 * the buffer. Finally, since field IDs are not validated, callback implementers
 * must ignore the unknown ones.
 *
 * Return: Zero on success, a negative value on error.
 */
int tlv_parse(tlv_callback callback, void *callback_data, const u8 *data,
	      size_t data_len)
{
	const u8 *data_ptr = data;
	struct tlv_entry entry;
	u16 parsed_field;
	u32 field_len;
	int ret;

	while (data_len) {
		if (data_len < sizeof(entry))
			return -EBADMSG;

		memcpy(&entry, data_ptr, sizeof(entry));
		data_ptr += sizeof(entry);
		data_len -= sizeof(entry);

		parsed_field = be16_to_cpu(entry.field);
		field_len = be32_to_cpu(entry.length);

		if (data_len < field_len)
			return -EBADMSG;

		pr_debug("Data: field: %u, len: %u\n", parsed_field, field_len);

		/* Zero field_len is allowed (e.g. for flags). */
		ret = callback(callback_data, parsed_field, data_ptr,
			       field_len);
		if (ret < 0) {
			pr_debug("Parsing of field %u failed, ret: %d\n",
				 parsed_field, ret);
			return ret;
		}

		data_ptr += field_len;
		data_len -= field_len;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(tlv_parse);
