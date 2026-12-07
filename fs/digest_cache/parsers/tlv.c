// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2017-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Parse a tlv digest list.
 */

#define pr_fmt(fmt) "digest_cache TLV PARSER: "fmt
#include <linux/module.h>
#include <linux/unaligned.h>
#include <linux/tlv_parser.h>
#include <linux/digest_cache.h>
#include <uapi/linux/tlv_digest_list.h>

#define kenter(FMT, ...) \
	pr_debug("==> %s(" FMT ")\n", __func__, ##__VA_ARGS__)
#define kleave(FMT, ...) \
	pr_debug("<== %s()" FMT "\n", __func__, ##__VA_ARGS__)

struct tlv_callback_data {
	struct digest_cache *digest_cache;
	enum hash_algo algo;
	enum digest_cache_types digest_type;
	u32 exp_num_entries;
	bool exp_num_entries_parsed;
	u32 cur_num_entries;
};

static const char * const tlv_digest_types[TLV_DIGEST_TYPE__LAST] = {
	[TLV_DIGEST_TYPE_CONTENT] = "content",
	[TLV_DIGEST_TYPE_FSVERITY] = "fsverity",
};

static_assert((unsigned int)TLV_DIGEST_TYPE__LAST ==
	      (unsigned int)DIGEST_CACHE_TYPE__LAST);

static const enum digest_cache_types
tlv_digest_types_map[TLV_DIGEST_TYPE__LAST] = {
	[TLV_DIGEST_TYPE_CONTENT] = DIGEST_CACHE_TYPE_CONTENT,
	[TLV_DIGEST_TYPE_FSVERITY] = DIGEST_CACHE_TYPE_FSVERITY,
};

/**
 * parse_digest_list_entry_digest - Parse TLV_DIGEST_LIST_ENTRY_DIGEST field
 * @tlv_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This function parses the TLV_DIGEST_LIST_ENTRY_DIGEST field (file digest).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int
parse_digest_list_entry_digest(struct tlv_callback_data *tlv_data,
			       enum tlv_digest_list_entry_fields field,
			       const u8 *field_data, u32 field_data_len)
{
	int ret;

	kenter(",%u,%u", field, field_data_len);

	if (field_data_len != hash_digest_size[tlv_data->algo]) {
		pr_debug("Unexpected data length %u, expected %d\n",
			 field_data_len, hash_digest_size[tlv_data->algo]);
		ret = -EBADMSG;
		goto out;
	}

	ret = digest_cache_htable_add(tlv_data->digest_cache, field_data,
				      tlv_data->algo, tlv_data->digest_type);
out:
	kleave(" = %d", ret);
	return ret;
}

/**
 * parse_digest_list_entry_path - Parse TLV_DIGEST_LIST_ENTRY_PATH field
 * @tlv_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This function handles the TLV_DIGEST_LIST_ENTRY_PATH field (file path). It
 * currently does not parse the data.
 *
 * Return: Zero.
 */
static int
parse_digest_list_entry_path(struct tlv_callback_data *tlv_data,
			     enum tlv_digest_list_entry_fields field,
			     const u8 *field_data, u32 field_data_len)
{
	kenter(",%u,%u", field, field_data_len);

	kleave(" = 0");
	return 0;
}

/**
 * digest_list_entry_callback - TLV_DIGEST_LIST_ENTRY callback
 * @callback_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This callback handles the fields of TLV_DIGEST_LIST_ENTRY (nested) data, and
 * calls the appropriate parser.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int digest_list_entry_callback(void *callback_data, u16 field,
				      const u8 *field_data, u32 field_data_len)
{
	struct tlv_callback_data *tlv_data;
	int ret;

	tlv_data = callback_data;

	switch (field) {
	case TLV_DIGEST_LIST_ENTRY_DIGEST:
		ret = parse_digest_list_entry_digest(tlv_data, field,
						     field_data,
						     field_data_len);
		break;
	case TLV_DIGEST_LIST_ENTRY_PATH:
		ret = parse_digest_list_entry_path(tlv_data, field, field_data,
						   field_data_len);
		break;
	default:
		pr_debug("Unhandled field %u\n", field);
		/* Just ignore non-relevant fields. */
		ret = 0;
		break;
	}

	return ret;
}

/**
 * parse_digest_list_algo - Parse TLV_DIGEST_LIST_ALGO field
 * @tlv_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This function parses the TLV_DIGEST_LIST_ALGO field (digest algorithm).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int parse_digest_list_algo(struct tlv_callback_data *tlv_data,
				  enum tlv_digest_list_fields field,
				  const u8 *field_data, u32 field_data_len)
{
	u16 algo;
	int ret = 0;

	kenter(",%u,%u", field, field_data_len);

	if (tlv_data->algo != HASH_ALGO__LAST) {
		pr_debug("Duplicate TLV_DIGEST_LIST_ALGO\n");
		ret = -EBADMSG;
		goto out;
	}

	if (field_data_len != sizeof(algo)) {
		pr_debug("Unexpected data length %u, expected %zu\n",
			 field_data_len, sizeof(algo));
		ret = -EBADMSG;
		goto out;
	}

	algo = get_unaligned_be16(field_data);
	if (algo >= HASH_ALGO__LAST) {
		pr_debug("Unexpected digest algo %u\n", algo);
		ret = -EBADMSG;
		goto out;
	}

	tlv_data->algo = algo;

	pr_debug("Digest algo: %s\n", hash_algo_name[algo]);
out:
	kleave(" = %d", ret);
	return ret;
}

/**
 * parse_digest_list_digest_type - Parse TLV_DIGEST_LIST_DIGEST_TYPE field
 * @tlv_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This function parses the TLV_DIGEST_LIST_DIGEST_TYPE field (digest type).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int parse_digest_list_digest_type(struct tlv_callback_data *tlv_data,
					 enum tlv_digest_list_fields field,
					 const u8 *field_data,
					 u32 field_data_len)
{
	u16 tlv_type;
	int ret = 0;

	kenter(",%u,%u", field, field_data_len);

	if (tlv_data->digest_type != DIGEST_CACHE_TYPE__LAST) {
		pr_debug("Duplicate TLV_DIGEST_LIST_DIGEST_TYPE\n");
		ret = -EBADMSG;
		goto out;
	}

	if (field_data_len != sizeof(tlv_type)) {
		pr_debug("Unexpected data length %u, expected %zu\n",
			 field_data_len, sizeof(tlv_type));
		ret = -EBADMSG;
		goto out;
	}

	tlv_type = get_unaligned_be16(field_data);
	if (tlv_type >= TLV_DIGEST_TYPE__LAST) {
		pr_debug("Unexpected digest type %u\n", tlv_type);
		ret = -EBADMSG;
		goto out;
	}

	tlv_data->digest_type = tlv_digest_types_map[tlv_type];

	pr_debug("Digest type: %s\n", tlv_digest_types[tlv_type]);
out:
	kleave(" = %d", ret);
	return ret;
}

/**
 * parse_digest_list_num_entries - Parse TLV_DIGEST_LIST_NUM_ENTRIES field
 * @tlv_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This function parses the TLV_DIGEST_LIST_NUM_ENTRIES field (digest list
 * entries).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int parse_digest_list_num_entries(struct tlv_callback_data *tlv_data,
					 enum tlv_digest_list_fields field,
					 const u8 *field_data,
					 u32 field_data_len)
{
	u32 num_entries;
	int ret = 0;

	kenter(",%u,%u", field, field_data_len);

	if (tlv_data->exp_num_entries_parsed) {
		pr_debug("Duplicate TLV_DIGEST_LIST_NUM_ENTRIES\n");
		ret = -EBADMSG;
		goto out;
	}

	if (field_data_len != sizeof(num_entries)) {
		pr_debug("Unexpected data length %u, expected %zu\n",
			 field_data_len, sizeof(num_entries));
		ret = -EBADMSG;
		goto out;
	}

	num_entries = get_unaligned_be32(field_data);
	if (!num_entries) {
		pr_debug("Number of entries cannot be zero\n");
		ret = -EBADMSG;
		goto out;
	}

	tlv_data->exp_num_entries = num_entries;
	tlv_data->exp_num_entries_parsed = true;
out:
	kleave(" = %d", ret);
	return ret;
}

/**
 * parse_digest_list_entry - Parse TLV_DIGEST_LIST_ENTRY field
 * @tlv_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This function parses the TLV_DIGEST_LIST_ENTRY field.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int parse_digest_list_entry(struct tlv_callback_data *tlv_data,
				   enum tlv_digest_list_fields field,
				   const u8 *field_data, u32 field_data_len)
{
	int ret;

	kenter(",%u,%u", field, field_data_len);

	if (tlv_data->algo == HASH_ALGO__LAST ||
	    tlv_data->digest_type == DIGEST_CACHE_TYPE__LAST) {
		pr_debug("Digest algo/type not set\n");
		ret = -EBADMSG;
		goto out;
	}

	if (tlv_data->cur_num_entries == 1) {
		ret = digest_cache_htable_init(tlv_data->digest_cache,
					       tlv_data->exp_num_entries,
					       tlv_data->algo,
					       tlv_data->digest_type);
		if (ret < 0)
			goto out;
	}

	ret = tlv_parse(digest_list_entry_callback, tlv_data, field_data,
			field_data_len);
out:
	kleave(" = %d", ret);
	return ret;
}

/**
 * digest_list_callback - Digest list callback
 * @callback_data: Callback data
 * @field: Field identifier
 * @field_data: Field data
 * @field_data_len: Length of @field_data
 *
 * This callback handles the digest list fields, and calls the appropriate
 * parser.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int digest_list_callback(void *callback_data, u16 field,
				const u8 *field_data, u32 field_data_len)
{
	struct tlv_callback_data *tlv_data;
	int ret;

	tlv_data = callback_data;

	switch (field) {
	case TLV_DIGEST_LIST_ALGO:
		ret = parse_digest_list_algo(tlv_data, field, field_data,
					     field_data_len);
		break;
	case TLV_DIGEST_LIST_DIGEST_TYPE:
		ret = parse_digest_list_digest_type(tlv_data, field, field_data,
						    field_data_len);
		break;
	case TLV_DIGEST_LIST_NUM_ENTRIES:
		ret = parse_digest_list_num_entries(tlv_data, field, field_data,
						    field_data_len);
		break;
	case TLV_DIGEST_LIST_ENTRY:
		if (++tlv_data->cur_num_entries > tlv_data->exp_num_entries) {
			pr_debug("Excess of digest list entries\n");
			return -EBADMSG;
		}

		ret = parse_digest_list_entry(tlv_data, field, field_data,
					      field_data_len);
		break;
	default:
		pr_debug("Unhandled field %u\n", field);
		/* Just ignore non-relevant fields. */
		ret = 0;
		break;
	}

	return ret;
}

/**
 * digest_list_parse_tlv - Parse a tlv digest list
 * @digest_cache: Digest cache
 * @data: Data to parse
 * @data_len: Length of @data
 *
 * This function parses a tlv digest list.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int digest_list_parse_tlv(struct digest_cache *digest_cache,
				 const u8 *data, size_t data_len)
{
	struct tlv_callback_data tlv_data = {
		.digest_cache = digest_cache,
		.algo = HASH_ALGO__LAST,
		.digest_type = DIGEST_CACHE_TYPE__LAST,
		.exp_num_entries = 0,
		.exp_num_entries_parsed = false,
		.cur_num_entries = 0,
	};
	int ret;

	ret = tlv_parse(digest_list_callback, &tlv_data, data, data_len);
	if (ret < 0)
		return ret;

	if (tlv_data.algo == HASH_ALGO__LAST ||
	    tlv_data.digest_type == DIGEST_CACHE_TYPE__LAST ||
	    !tlv_data.exp_num_entries_parsed) {
		pr_debug("Missing mandatory fields\n");
		return -EBADMSG;
	}

	if (tlv_data.cur_num_entries != tlv_data.exp_num_entries) {
		pr_debug("Mismatch of declared and parsed number of digest list entries\n");
		return -EBADMSG;
	}

	return 0;
}

static struct digest_list_parser tlv_parser = {
	.name = "tlv",
	.owner = THIS_MODULE,
	.func = digest_list_parse_tlv,
};

static int __init tlv_parser_init(void)
{
	return digest_cache_register_parser(&tlv_parser);
}

static void __exit tlv_parser_exit(void)
{
	digest_cache_unregister_parser(&tlv_parser);
}

module_init(tlv_parser_init);
module_exit(tlv_parser_exit);

MODULE_AUTHOR("Roberto Sassu <roberto.sassu@huawei.com>");
MODULE_DESCRIPTION("TLV digest list parser");
MODULE_LICENSE("Dual MIT/GPL");
