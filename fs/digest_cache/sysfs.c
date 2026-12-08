// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the sysfs interface of the Integrity Digest Cache.
 */

#define pr_fmt(fmt) "digest_cache: "fmt

#include <linux/kobject.h>
#include <linux/sysfs.h>

#include "internal.h"

static struct kobject *digest_cache_kobj;

/**
 * default_path_store - Store default path
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer with the new path
 * @buf_len: Length of @buf
 *
 * This function sets the new default path where digest lists can be found.
 * Can be either a regular file or a directory.
 *
 * Return: Length of path written on success, a negative value otherwise.
 */
static ssize_t default_path_store(struct kobject *kobj,
				  struct kobj_attribute *attr,
				  const char *buf, size_t buf_len)
{
	char *new_default_path_str, *old_default_path_str;
	u64 seq_num;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (buf[0] != '/') {
		pr_err("Default path must be absolute\n");
		return -EINVAL;
	}

	if (buf[buf_len - 1] == '\n') {
		pr_err("Default path ending with newline\n");
		return -EINVAL;
	}

	new_default_path_str = kstrndup(buf, buf_len, GFP_KERNEL);
	if (!new_default_path_str)
		return -ENOMEM;

	down_write(&digest_cache_change_sem);
	old_default_path_str = digest_cache_def_path_str;
	digest_cache_def_path_str = new_default_path_str;
	seq_num = atomic64_inc_return(&digest_cache_seq_num);

	pr_debug("New path %s, sequence number %llu\n",
		 digest_cache_def_path_str, seq_num);
	up_write(&digest_cache_change_sem);
	kfree(old_default_path_str);

	return buf_len;
}

/**
 * default_path_show - Show default path
 * @kobj: Kernel object of the sysfs interface
 * @attr: Attributes of the kernel object
 * @buf: Buffer to fill
 *
 * This function returns the current default path where digest lists can be
 * found. Can be either a regular file or a directory.
 *
 * Return: Length of path read on success, a negative value otherwise.
 */
static ssize_t default_path_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	int ret;

	down_read(&digest_cache_change_sem);
	ret = sysfs_emit(buf, "%s\n", digest_cache_def_path_str);
	up_read(&digest_cache_change_sem);
	return ret;
}

static struct kobj_attribute default_path_attr =
					__ATTR_RW_MODE(default_path, 0600);

static struct attribute *digest_cache_attrs[] = {
	&default_path_attr.attr,
	NULL,
};

static const struct attribute_group digest_cache_attr_group = {
	.attrs = digest_cache_attrs,
};

/**
 * digest_cache_sysfs_init - Initialize the sysfs interface
 *
 * This function initializes the sysfs interfaces, for configuration
 * by user space.
 *
 * It creates 'default_path', allowing user space to change the default
 * directory where digest lists are searched.
 *
 * Return: Zero on success, a negative value otherwise.
 */
int __init digest_cache_sysfs_init(void)
{
	int ret;

	digest_cache_kobj = kobject_create_and_add("digest_cache", kernel_kobj);
	if (!digest_cache_kobj)
		return -ENOMEM;

	ret = sysfs_create_group(digest_cache_kobj, &digest_cache_attr_group);
	if (ret < 0) {
		kobject_put(digest_cache_kobj);
		return ret;
	}

	return 0;
}
