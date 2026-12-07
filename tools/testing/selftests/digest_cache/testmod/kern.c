// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the kernel module to interact with the Integrity Digest Cache.
 */

#define pr_fmt(fmt) "digest_cache TESTMOD: "fmt
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/dynamic_debug.h>
#include <linux/digest_cache.h>
#include <linux/kprobes.h>
#include <linux/hex.h>
#include <linux/kernel_read_file.h>
#include <crypto/hash_info.h>

#include "../common.h"

/**
 * struct verif - Structure representing an Integrity Digest Cache verifier
 * @update: Digest cache update method
 * @read: Digest cache read method
 * @enabled: Whether or not the verifier is enabled
 *
 * This structure represents an Integrity Digest Cache verifier, with the
 * ability of attaching data to a digest cache and reading them back from it.
 */
struct verif {
	int (*update)(struct file *file);
	ssize_t (*read)(struct kobject *kobj, struct kobj_attribute *attr,
			char *buf);
	bool enabled;
};

static struct digest_cache *digest_cache;
static struct file *lookup_filp;
static enum hash_algo lookup_algo;
static enum digest_cache_types lookup_digest_type;
static bool kp_registered;
static int cur_verif_index;
static char prefetch_buf[PAGE_SIZE];
static u64 prefetch_buf_off, found_serial;
/* Protects concurrent prefetch buffer updates. */
static DEFINE_SPINLOCK(prefetch_lock);
/* Protect write/read requests (except for GET_PUT command). */
static DEFINE_MUTEX(request_mutex);

static const char * const digest_cache_types[DIGEST_CACHE_TYPE__LAST] = {
	[DIGEST_CACHE_TYPE_CONTENT] = "content",
	[DIGEST_CACHE_TYPE_FSVERITY] = "fsverity",
};

/**
 * filename_update - 'Filename' verifier update method
 * @file: Digest cache file descriptor
 *
 * Append the digest list file name to the digest cache associated to the
 * passed file descriptor.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int filename_update(struct file *file)
{
	struct name_snapshot filename;
	size_t flen;
	int ret;

	take_dentry_name_snapshot(&filename, file_dentry(file));
	flen = strlen(filename.name.name);
	if (!flen) {
		pr_debug("Empty file name string\n");
		release_dentry_name_snapshot(&filename);
		return -EINVAL;
	}

	ret = digest_cache_verif_set(file, verifs_str[VERIF_FILENAME],
				     filename.name.name, flen + 1, GFP_ATOMIC);
	release_dentry_name_snapshot(&filename);
	return ret;
}

/**
 * number_update - 'Number' verifier update method
 * @file: Digest cache file descriptor
 *
 * Append the digest list sequence number suffix from the file name to the
 * digest cache associated to the passed file descriptor.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int number_update(struct file *file)
{
	struct name_snapshot filename;
	unsigned long number = ULONG_MAX;
	size_t flen;
	int ret;

	take_dentry_name_snapshot(&filename, file_dentry(file));
	flen = strlen(filename.name.name);
	if (!flen) {
		pr_debug("Empty file name string\n");
		release_dentry_name_snapshot(&filename);
		return -EINVAL;
	}

	while (flen) {
		if (filename.name.name[flen - 1] < '0' ||
		    filename.name.name[flen - 1] > '9')
			break;

		flen--;
	}

	ret = kstrtoul(filename.name.name + flen, 10, &number);

	release_dentry_name_snapshot(&filename);

	if (ret < 0) {
		pr_debug("Failed to convert filename %pd into number\n",
			 file_dentry(file));
		return ret;
	}

	return digest_cache_verif_set(file, verifs_str[VERIF_NUMBER], &number,
				      sizeof(number), GFP_ATOMIC);
}

/**
 * prefetch_update - 'Prefetch' verifier update method
 * @file: Digest cache file descriptor
 *
 * Append the digest list file name to the prefetch buffer (not to the digest
 * cache).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int prefetch_update(struct file *file)
{
	struct name_snapshot filename;
	size_t flen;

	take_dentry_name_snapshot(&filename, file_dentry(file));
	flen = strlen(filename.name.name);
	if (!flen) {
		pr_debug("Empty file name string\n");
		release_dentry_name_snapshot(&filename);
		return -EINVAL;
	}

	spin_lock(&prefetch_lock);
	prefetch_buf_off += scnprintf(prefetch_buf + prefetch_buf_off,
				      sizeof(prefetch_buf) - prefetch_buf_off,
				      "%s%s", prefetch_buf_off ? "," : "",
				      filename.name.name);
	spin_unlock(&prefetch_lock);
	release_dentry_name_snapshot(&filename);
	return 0;
}

/**
 * filename_read - 'Filename' verifier read method
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer to fill
 *
 * Read back the digest list file name from the looked up digest cache.
 *
 * Return: Number of bytes read on success, a negative value otherwise.
 */
static ssize_t filename_read(struct kobject *kobj, struct kobj_attribute *attr,
			     char *buf)
{
	char filename[NAME_MAX + 1];
	ssize_t ret;

	ret = digest_cache_verif_read(found_serial, verifs_str[VERIF_FILENAME],
				      filename, sizeof(filename), 0);
	if (ret < 0)
		return ret;

	return sysfs_emit(buf, "%.*s", (int)ret, filename);
}

/**
 * number_read - 'Number' verifier read method
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer to fill
 *
 * Read back the sequence number suffix from the looked up digest cache.
 *
 * Return: Number of bytes read on success, a negative value otherwise.
 */
static ssize_t number_read(struct kobject *kobj, struct kobj_attribute *attr,
			   char *buf)
{
	unsigned long number;
	ssize_t ret;

	ret = digest_cache_verif_read(found_serial, verifs_str[VERIF_NUMBER],
				      &number, sizeof(number), 0);
	if (ret < 0)
		return ret;

	return sysfs_emit(buf, "%lu", number);
}

/**
 * prefetch_read - 'Prefetch' verifier read method
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer to fill
 *
 * Read back the content of the prefetch buffer.
 *
 * Return: Number of bytes read on success, a negative value otherwise.
 */
static ssize_t prefetch_read(struct kobject *kobj, struct kobj_attribute *attr,
			     char *buf)
{
	ssize_t ret;

	spin_lock(&prefetch_lock);
	ret = sysfs_emit(buf, "%.*s", (int)prefetch_buf_off, prefetch_buf);
	memset(prefetch_buf, 0, sizeof(prefetch_buf));
	prefetch_buf_off = 0;
	spin_unlock(&prefetch_lock);
	return ret;
}

static struct verif verifs_methods[] = {
	[VERIF_FILENAME] = { .update = filename_update, .read = filename_read },
	[VERIF_NUMBER] = { .update = number_update, .read = number_read },
	[VERIF_PREFETCH] = { .update = prefetch_update, .read = prefetch_read },
};

/**
 * handle_digest_cache_get_cmd - Handle the get command
 * @data: Debug command arguments
 * @cmd: Debug command identifier
 * @cmd_str: Debug command string
 *
 * Obtain a digest cache from the passed path.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int handle_digest_cache_get_cmd(char *data, int cmd, const char *cmd_str)
{
	char *data_ptr = data, *path_str;
	struct file *filp;
	int ret;

	if (digest_cache) {
		pr_debug("Digest cache exists, doing a put\n");
		digest_cache_put(digest_cache);
		digest_cache = NULL;
	}

	path_str = strsep(&data_ptr, "|");
	if (!path_str) {
		pr_debug("No path\n");
		return -EINVAL;
	}

	filp = filp_open(path_str, O_RDONLY, 0);
	if (IS_ERR(filp)) {
		pr_debug("Cannot open file %s\n", path_str);
		return (int)PTR_ERR(filp);
	}

	digest_cache = digest_cache_get(filp);
	ret = (digest_cache) ? 0 : -ENOENT;
	pr_debug("digest cache get %s, ret: %d\n", path_str, ret);
	fput(filp);
	return ret;
}

/**
 * handle_digest_cache_lookup_digest_cmd - Handle the lookup digest commands
 * @data: Debug command arguments
 * @cmd: Debug command identifier
 * @cmd_str: Debug command string
 *
 * Perform a digest lookup in the digest cache created from the given path.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int handle_digest_cache_lookup_digest_cmd(char *data, int cmd,
						 const char *cmd_str)
{
	char *data_ptr = data, *path_str, *algo_str, *digest_str;
	char *algo_digest_str, *digest_type_str;
	u8 digest[MAX_DIGEST_SIZE];
	struct file *filp;
	int ret, algo, digest_type;

	if (cmd == DIGEST_CACHE_LOOKUP_DIGEST_NORETRY && !digest_cache) {
		pr_debug("No digest cache\n");
		return -ENOENT;
	}

	path_str = strsep(&data_ptr, "|");
	if (!path_str) {
		pr_debug("No path\n");
		return -EINVAL;
	}

	algo_digest_str = strsep(&data_ptr, "|");

	algo_str = strsep(&algo_digest_str, ":");
	digest_str = algo_digest_str;

	digest_type_str = strsep(&data_ptr, "|");
	if (!algo_str || !digest_str || !digest_type_str) {
		pr_debug("No algo or digest or digest type\n");
		return -EINVAL;
	}

	algo = match_string(hash_algo_name, HASH_ALGO__LAST, algo_str);
	if (algo < 0) {
		pr_debug("Unknown algorithm %s\n", algo_str);
		return algo;
	}

	lookup_algo = algo;

	digest_type = match_string(digest_cache_types, DIGEST_CACHE_TYPE__LAST,
				   digest_type_str);
	if (digest_type < 0) {
		pr_debug("Unknown digest type %s\n", digest_type_str);
		return digest_type;
	}

	lookup_digest_type = digest_type;

	ret = hex2bin(digest, digest_str, hash_digest_size[algo]);
	if (ret < 0) {
		pr_debug("Invalid digest %s:%s\n", algo_str, digest_str);
		return ret;
	}

	filp = filp_open(path_str, O_RDONLY, 0);
	if (IS_ERR(filp)) {
		pr_debug("Cannot open file %s\n", path_str);
		return (int)PTR_ERR(filp);
	}

	ret = -ENOENT;

	if (cmd == DIGEST_CACHE_LOOKUP_DIGEST_NORETRY) {
		ret = digest_cache_lookup_digest_noretry(filp, digest_cache,
							 digest, algo,
							 digest_type,
							 &found_serial);
		if (ret < 0)
			found_serial = 0;
	} else {
		found_serial = digest_cache_lookup_digest(filp, digest, algo,
							  digest_type);
	}

	/* Revalidation refers to the last lookup. */
	if (lookup_filp)
		fput(lookup_filp);

	lookup_filp = filp;

	if (found_serial)
		ret = 0;

	pr_debug("%s:%s digest_cache_lookup_digest%s %s, ret: %d\n", algo_str,
		 digest_str, (cmd == DIGEST_CACHE_LOOKUP_DIGEST_NORETRY) ?
		 "_noretry" : "", path_str, ret);
	return ret;
}

/**
 * handle_digest_cache_lookup_revalidate_cmd - Handle the lookup revalidate cmd
 *
 * Revalidate the currently found digest cache from its serial.
 *
 * Return: Zero if no revalidation is necessary, -EAGAIN otherwise.
 */
static int handle_digest_cache_lookup_revalidate_cmd(void)
{
	bool revalidate = true;
	int ret;

	if (lookup_filp)
		revalidate = digest_cache_lookup_revalidate(lookup_filp,
							    lookup_algo,
							    lookup_digest_type,
							    found_serial, true);

	ret = (revalidate) ? -EAGAIN : 0;

	pr_debug("digest cache lookup revalidate, ret: %d\n", ret);
	return ret;
}

/**
 * handle_digest_cache_put_cmd - Handle the put command
 * @data: Debug command arguments
 * @cmd: Debug command identifier
 * @cmd_str: Debug command string
 *
 * Release the requested digest cache.
 *
 * Return: Zero.
 */
static int handle_digest_cache_put_cmd(char *data, int cmd, const char *cmd_str)
{
	if (digest_cache) {
		digest_cache_put(digest_cache);
		digest_cache = NULL;
	}

	pr_debug("digest cache put, ret: %d\n", 0);
	return 0;
}

/**
 * handle_digest_cache_verif_cmd - Handle the verif commands
 * @data: Debug command arguments
 * @cmd: Debug command identifier
 * @cmd_str: Debug command string
 *
 * Enable, disable or set a verifier.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int handle_digest_cache_verif_cmd(char *data, int cmd,
					 const char *cmd_str)
{
	char *data_ptr = data, *verif_name_str;
	int verif_index;

	if (!kp_registered)
		return -EOPNOTSUPP;

	verif_name_str = strsep(&data_ptr, "|");
	if (!verif_name_str) {
		pr_debug("No verifier name\n");
		return -EINVAL;
	}

	verif_index = match_string(verifs_str, ARRAY_SIZE(verifs_str),
				   verif_name_str);
	if (verif_index < 0) {
		pr_debug("Unknown verifier name %s\n", verif_name_str);
		return verif_index;
	}

	if (cmd == DIGEST_CACHE_ENABLE_VERIF)
		WRITE_ONCE(verifs_methods[verif_index].enabled, true);
	else if (cmd == DIGEST_CACHE_DISABLE_VERIF)
		WRITE_ONCE(verifs_methods[verif_index].enabled, false);
	else
		cur_verif_index = verif_index;

	pr_debug("digest cache %s %s, ret: %d\n", cmd_str, verif_name_str,
		 0);
	return 0;
}

/**
 * handle_digest_cache_get_put_cmd - Handle the get_put command
 * @data: Debug command arguments
 * @cmd: Debug command identifier
 * @cmd_str: Debug command string
 *
 * Get and put a digest cache.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int handle_digest_cache_get_put_cmd(char *data, int cmd,
					   const char *cmd_str)
{
	struct digest_cache *tmp_digest_cache;
	char *data_ptr = data, *path_str;
	struct file *filp;
	int ret = -ENOENT;

	path_str = strsep(&data_ptr, "|");
	if (!path_str) {
		pr_debug("No path\n");
		return -EINVAL;
	}

	filp = filp_open(path_str, O_RDONLY, 0);
	if (IS_ERR(filp)) {
		pr_debug("Cannot open file %s\n", path_str);
		return (int)PTR_ERR(filp);
	}

	tmp_digest_cache = digest_cache_get(filp);
	if (tmp_digest_cache) {
		digest_cache_put(tmp_digest_cache);
		ret = 0;
	}
	fput(filp);
	pr_debug("digest cache get_put %s, ret: %d\n", path_str, ret);
	return ret;
}

/**
 * digest_cache_debug_store - Write method of the debug interface
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer with the new path
 * @buf_len: Length of @buf
 *
 * Parse the command received from the user application and execute it.
 *
 * All the commands except DIGEST_CACHE_GET_PUT are serialized with the
 * request_mutex lock.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static ssize_t digest_cache_debug_store(struct kobject *kobj,
					struct kobj_attribute *attr,
					const char *buf, size_t buf_len)
{
	char *data, *data_ptr, *cmd_str;
	int ret, cmd;

	data = kstrndup(buf, buf_len, GFP_KERNEL);
	if (!data)
		return -ENOMEM;

	data_ptr = data;

	cmd_str = strsep(&data_ptr, "|");
	if (!cmd_str) {
		pr_debug("No command\n");
		ret = -EINVAL;
		goto out;
	}

	cmd = match_string(commands_str, DIGEST_CACHE__LAST, cmd_str);
	if (cmd < 0) {
		pr_debug("Unknown command %s\n", cmd_str);
		ret = cmd;
		goto out;
	}

	if (cmd != DIGEST_CACHE_GET_PUT)
		mutex_lock(&request_mutex);

	switch (cmd) {
	case DIGEST_CACHE_GET:
		ret = handle_digest_cache_get_cmd(data_ptr, cmd, cmd_str);
		break;
	case DIGEST_CACHE_LOOKUP_DIGEST_NORETRY:
		fallthrough;
	case DIGEST_CACHE_LOOKUP_DIGEST:
		ret = handle_digest_cache_lookup_digest_cmd(data_ptr, cmd,
							    cmd_str);
		break;
	case DIGEST_CACHE_LOOKUP_REVALIDATE:
		ret = handle_digest_cache_lookup_revalidate_cmd();
		break;
	case DIGEST_CACHE_PUT:
		ret = handle_digest_cache_put_cmd(data_ptr, cmd, cmd_str);
		break;
	case DIGEST_CACHE_ENABLE_VERIF:
	case DIGEST_CACHE_DISABLE_VERIF:
		if (!kp_registered) {
			ret = -EOPNOTSUPP;
			break;
		}

		spin_lock(&prefetch_lock);
		memset(prefetch_buf, 0, sizeof(prefetch_buf));
		prefetch_buf_off = 0;
		spin_unlock(&prefetch_lock);
		fallthrough;
	case DIGEST_CACHE_SET_VERIF:
		ret = handle_digest_cache_verif_cmd(data_ptr, cmd, cmd_str);
		break;
	case DIGEST_CACHE_GET_PUT:
		ret = handle_digest_cache_get_put_cmd(data_ptr, cmd, cmd_str);
		break;
	default:
		ret = -EINVAL;
		break;
	}

	if (cmd != DIGEST_CACHE_GET_PUT)
		mutex_unlock(&request_mutex);
out:
	kfree(data);

	pr_debug("Return: %d\n", ret);

	if (ret < 0)
		return ret;

	return (ssize_t)buf_len;
}

/**
 * digest_cache_debug_show - Read method of the debug interface
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer to fill
 *
 * Execute the read method of the currently selected verifier (through the
 * cur_verif_index variable). The selected method is executed under the
 * request_mutex lock.
 *
 * Return: Number of bytes emitted on success, a negative value otherwise.
 */
static ssize_t digest_cache_debug_show(struct kobject *kobj,
				       struct kobj_attribute *attr, char *buf)
{
	ssize_t ret;

	mutex_lock(&request_mutex);
	ret = verifs_methods[cur_verif_index].read(kobj, attr, buf);
	mutex_unlock(&request_mutex);
	return ret;
}

#ifdef CONFIG_HAVE_REGS_AND_STACK_ACCESS_API

/**
 * kernel_post_read_file_hook - Test kernel_post_read_file security hook
 * @p: Kprobe structure
 * @regs: Kprobe registers
 *
 * Implement a kernel_post_read_file security hook and attach it with kprobe,
 * to act as an Integrity Provider for the Integrity Digest Cache. Call the
 * update method of the currently enabled verifiers.
 *
 * Return: Zero.
 */
static int __kprobes
kernel_post_read_file_hook(struct kprobe *p __always_unused,
			   struct pt_regs *regs)
{
	struct file *file = (struct file *)regs_get_kernel_argument(regs, 0);
	enum kernel_read_file_id id = regs_get_kernel_argument(regs, 3);
	int ret, i;

	if (id != READING_DIGEST_LIST)
		return 0;

	for (i = 0; i < ARRAY_SIZE(verifs_methods); i++) {
		if (!READ_ONCE(verifs_methods[i].enabled))
			continue;

		ret = verifs_methods[i].update(file);
		if (ret < 0)
			return 0;
	}

	return 0;
}

#endif

static struct kprobe kp = {
	.symbol_name = "security_kernel_post_read_file",
};

static struct kobj_attribute debug_attr = __ATTR_RW_MODE(digest_cache_debug,
							 0600);

/**
 * digest_cache_debug_init - Initialize the debugging module
 *
 * Initialize the debugging module.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int __init digest_cache_debug_init(void)
{
	int ret;

#ifdef CONFIG_HAVE_REGS_AND_STACK_ACCESS_API
	kp.pre_handler = kernel_post_read_file_hook;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		pr_err("register_kprobe failed, returned %d\n", ret);
		return ret;
	}

	kp_registered = true;
#else
	pr_warn("No CONFIG_HAVE_REGS_AND_STACK_ACCESS_API, verifiers unavailable\n");
#endif
	ret = sysfs_create_file(kernel_kobj, &debug_attr.attr);
	if (ret < 0) {
		pr_err("Failed to create debug interface, ret: %d\n", ret);
		if (kp_registered)
			unregister_kprobe(&kp);
	}

	return ret;
}

/**
 * digest_cache_debug_fini - Deinitialize the debugging module
 *
 * Deinitialize the debugging module.
 */
static void __exit digest_cache_debug_fini(void)
{
	sysfs_remove_file(kernel_kobj, &debug_attr.attr);

	if (kp_registered) {
		unregister_kprobe(&kp);
		pr_debug("kprobe at %p unregistered\n", kp.addr);
	}

	if (digest_cache) {
		digest_cache_put(digest_cache);
		digest_cache = NULL;
	}

	if (lookup_filp) {
		fput(lookup_filp);
		lookup_filp = NULL;
	}
}

module_init(digest_cache_debug_init);
module_exit(digest_cache_debug_fini);
MODULE_AUTHOR("Roberto Sassu <roberto.sassu@huawei.com>");
MODULE_DESCRIPTION("Kernel module for testing Integrity Digest Cache");
MODULE_LICENSE("Dual MIT/GPL");
