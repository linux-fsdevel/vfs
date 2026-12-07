// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2024-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the code to register digest list parsers.
 */

#define pr_fmt(fmt) "digest_cache: "fmt
#include <linux/namei.h>
#include <uapi/linux/module.h>
#include <linux/capability.h>
#include <linux/user_namespace.h>
#include <linux/syscalls.h>
#include <linux/vmalloc.h>
#include <linux/fs_struct.h>
#include <linux/init_task.h>
#include <generated/utsrelease.h>

#include "internal.h"

#define PARSERS_DIR \
	"/lib/modules/" UTS_RELEASE "/kernel/fs/digest_cache/parsers"

static DEFINE_RWLOCK(parsers_rwlock);
static LIST_HEAD(parsers);

/**
 * load_parser - Load kernel module containing a parser
 * @name: Name of the parser to load
 * @name_len: Length of @name
 *
 * This function opens a kernel module file in
 * /lib/modules/<kernel release>/kernel/fs/digest_cache/parsers (tries both
 * with the compress suffix and without), and executes ksys_finit_module() to
 * load the kernel module. After kernel module initialization, the parser
 * should be found in the linked list of parsers.
 *
 * Return: Zero if kernel module is loaded, a negative value otherwise.
 */
static int load_parser(const char *name, size_t name_len)
{
	const char *compress_suffix = "";
	char *parser_path;
	struct file *file;
	struct path path;
	int ret = 0, flags = 0;

	/* Must be kept in sync with kernel/module/Kconfig. */
	if (IS_ENABLED(CONFIG_MODULE_COMPRESS_GZIP))
		compress_suffix = ".gz";
	else if (IS_ENABLED(CONFIG_MODULE_COMPRESS_XZ))
		compress_suffix = ".xz";
	else if (IS_ENABLED(CONFIG_MODULE_COMPRESS_ZSTD))
		compress_suffix = ".zst";

	if (strlen(compress_suffix))
		flags |= MODULE_INIT_COMPRESSED_FILE;

	parser_path = kasprintf(GFP_KERNEL, "%s/%.*s.ko%s", PARSERS_DIR,
				(int)name_len, name, compress_suffix);
	if (!parser_path)
		return -ENOMEM;

	scoped_with_init_fs()
		ret = kern_path(parser_path, 0, &path);
	if (ret == -ENOENT && flags) {
		parser_path[strlen(parser_path) -
			    strlen(compress_suffix)] = '\0';
		scoped_with_init_fs()
			ret = kern_path(parser_path, 0, &path);
		if (!ret)
			flags &= ~MODULE_INIT_COMPRESSED_FILE;
	}

	if (ret < 0) {
		pr_debug("Cannot access %s\n", parser_path);
		goto out;
	}

	if (!S_ISREG(d_backing_inode(path.dentry)->i_mode)) {
		ret = -EINVAL;
		goto out_path;
	}

	/* No recursion, digest_cache_get() rejects fds opened by us. */
	file = kernel_file_open(&path, O_RDONLY, digest_cache_cred);
	if (IS_ERR(file)) {
		pr_debug("Cannot open %s\n", parser_path);
		ret = PTR_ERR(file);
		goto out_path;
	}

	ret = ksys_finit_module(file, "", flags);
	if (ret < 0)
		pr_debug("Cannot load module %s\n", parser_path);

	fput(file);
out_path:
	path_put(&path);
out:
	kfree(parser_path);
	return ret;
}

/**
 * lookup_get_parser - Lookup and get parser among registered ones
 * @name: Name of the parser to search
 * @name_len: Length of @name
 *
 * This function searches a parser among the registered ones, and returns it
 * to the caller, after incrementing the kernel module reference count.
 *
 * Must be called with parsers_rwlock held for reading.
 *
 * Return: A parser structure if parser is found and available, NULL otherwise.
 */
static struct digest_list_parser *lookup_get_parser(const char *name,
						    size_t name_len)
{
	struct digest_list_parser *entry, *found = NULL;

	list_for_each_entry(entry, &parsers, list) {
		if (name_len == strlen(entry->name) &&
		    !strncmp(entry->name, name, name_len) &&
		    try_module_get(entry->owner)) {
			found = entry;
			break;
		}
	}

	return found;
}

/**
 * put_parser - Put parser
 * @parser: Parser to put
 *
 * This function decreases the kernel module reference count.
 */
static void put_parser(struct digest_list_parser *parser)
{
	module_put(parser->owner);
}

/**
 * digest_cache_parse_digest_list - Parse a digest list
 * @digest_cache: Digest cache
 * @data: Data to parse
 * @data_len: Length of @data
 *
 * This function selects a parser for a digest list depending on its file name,
 * and calls the appropriate parsing function. It expects the file name to be
 * in the format: [<seq num>-]<digest list format>-<digest list name>.
 * <seq num>- is optional.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_parse_digest_list(struct digest_cache *digest_cache,
				   const u8 *data, size_t data_len)
{
	char *filename, *format, *next_sep;
	struct digest_list_parser *parser;
	char *path_str = digest_cache->path_str;
	size_t format_len;
	bool retried = false, mod_capable = false;
	int ret = -EINVAL;

	filename = strrchr(path_str, '/');
	if (!filename)
		return ret;

	/*
	 * Since no digest list parser name starts with a digit (forbidden),
	 * this is a reliable way to detect if <seq num> has been prepended to
	 * the digest list file name.
	 */
	for (format = ++filename; *format >= '0' && *format <= '9'; format++)
		;

	if (format != filename) {
		if (*format != '-')
			return ret;

		format++;
	}

	next_sep = strchr(format, '-');
	if (!next_sep)
		return ret;

	format_len = next_sep - format;
	if (!format_len) {
		pr_debug("Format length must be greater than zero\n");
		return ret;
	}

	pr_debug("Parsing %s, format: %.*s, size: %zd\n", path_str,
		 (int)format_len, format, data_len);
retry:
	read_lock(&parsers_rwlock);
	parser = lookup_get_parser(format, format_len);
	read_unlock(&parsers_rwlock);

	if (!parser && !retried) {
		mod_capable = ns_capable_noaudit(&init_user_ns, CAP_SYS_MODULE);
		if (mod_capable) {
			ret = load_parser(format, format_len);
			if (ret < 0 && ret != -EEXIST)
				return ret;

			retried = true;
			goto retry;
		}
	}

	if (!parser) {
		pr_debug("Digest list parser %.*s not found%s\n",
			 (int)format_len, format,
			 mod_capable ? "" : " (cannot load module)");
		return mod_capable ? -ENOENT : -EAGAIN;
	}

	ret = parser->func(digest_cache, data, data_len);
	put_parser(parser);

	return ret;
}

/**
 * digest_cache_parser_name_valid - Check if the parser name is valid
 * @name: Parser name
 * @name_len: Length of @name
 *
 * This function checks if the passed parser name is valid.
 *
 * Return: True if the passed parser name is valid, false otherwise.
 */
static bool digest_cache_parser_name_valid(const char *name,
					   unsigned int name_len)
{
	if ((name[0] >= '0' && name[0] <= '9') || strchr(name, '-')) {
		pr_debug("Digest list parser name \'%s\' cannot start with a digit and cannot contain '-'\n",
			 name);
		return false;
	}

	if (name_len >= PARSER_MAX_NAME_LENGTH) {
		pr_debug("Parser name \'%s\' too long, current: %u, max: %d\n",
			 name, name_len, PARSER_MAX_NAME_LENGTH);
		return false;
	}

	return true;
}

/**
 * digest_cache_register_parser - Register new parser
 * @parser: Parser structure to register
 *
 * This function searches the parser name among the registered ones and, if not
 * found, appends the parser to the linked list of parsers.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int digest_cache_register_parser(struct digest_list_parser *parser)
{
	unsigned int name_len = strlen(parser->name);
	struct digest_list_parser *p;
	int ret = 0;

	if (!digest_cache_parser_name_valid(parser->name, name_len))
		return -EINVAL;

	write_lock(&parsers_rwlock);
	p = lookup_get_parser(parser->name, name_len);
	if (p) {
		put_parser(p);
		ret = -EEXIST;
		goto out;
	}

	list_add_tail(&parser->list, &parsers);
out:
	pr_debug("Digest list parser \'%s\' %s registered\n", parser->name,
		 (ret < 0) ? "cannot be" : "successfully");
	write_unlock(&parsers_rwlock);
	return ret;
}
EXPORT_SYMBOL_GPL(digest_cache_register_parser);

/**
 * digest_cache_unregister_parser - Unregister parser
 * @parser: Parser structure to unregister
 *
 * This function removes the passed parser from the linked list of parsers.
 */
void digest_cache_unregister_parser(struct digest_list_parser *parser)
{
	write_lock(&parsers_rwlock);
	list_del(&parser->list);
	write_unlock(&parsers_rwlock);

	pr_debug("Digest list parser \'%s\' successfully unregistered\n",
		 parser->name);
}
EXPORT_SYMBOL_GPL(digest_cache_unregister_parser);
