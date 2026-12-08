// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Implement the tests of the Integrity Digest Cache.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <limits.h>
#include <pthread.h>
#include <fts.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/syscall.h>

#include "generators.h"

#include "../kselftest_harness.h"
#include "../../../../include/uapi/linux/xattr.h"

#define TEST_F_CUSTOM(fixture, func) \
	TEST_F(fixture, func) { \
		ASSERT_EQ(0, func(self, _metadata)); \
	}

#define DIGEST_CACHE_DIR "/sys/kernel/digest_cache"
#define DIGEST_CACHE_PATH_INTERFACE DIGEST_CACHE_DIR "/default_path"
#define DIGEST_CACHE_DEBUG_INTERFACE "/sys/kernel/digest_cache_debug"

#define BASE_DIR_TEMPLATE "/tmp/digest_cache_test_dirXXXXXX"
#define DIGEST_LISTS_SUBDIR "digest_lists"
#define NUM_DIGEST_LISTS_PREFETCH 102
#define BUF_SIZE 4096
#define FTS_ARGS 2
#define TRUNCATE_OFFSET 4
#define PREFETCH_GROUP 3
#define UINT64_STRLEN_NUL 21

#define DIR_NUM_FILES 10
#define DIR_NUM_FILES_STR "10"
#define DIR_FIRST_REMOVED 7
#define DIR_FIRST_REMOVED_STR "7"
#define DIR_SECOND_REMOVED 6
#define DIR_SECOND_REMOVED_STR "6"
#define DIR_NUM_REMOVED 2

#define DIGEST_NUM_0 0
#define DIGEST_NUM_NUMBERS_1 1
#define DIGEST_NUM_NUMBERS_5 5

#define TLV_FILE_PREFIX "tlv-"

#define write_log TH_LOG

#ifndef fallthrough
#define fallthrough __attribute__((__fallthrough__))
#endif

static const char * const digest_cache_types[DIGEST_CACHE_TYPE__LAST] = {
	[DIGEST_CACHE_TYPE_CONTENT] = "content",
	[DIGEST_CACHE_TYPE_FSVERITY] = "fsverity",
};

/**
 * struct thread_arg - Data passed to a thread for async prefetch
 * @suffix: File suffix
 * @delay: Thread start delay
 * @base_dir: Test base directory
 *
 * This structure contains the information for a thread for async prefetch.
 */
struct thread_arg {
	unsigned int suffix;
	unsigned int delay;
	char *base_dir;
};

/**
 * struct shared_data - Data shared within a test
 * @base_dir: Test base directory
 * @digest_lists_dir: Digest lists directory
 * @base_dirfd: Test base directory file descriptor
 * @digest_lists_dirfd: Digest lists directory file descriptor
 * @debugfd: Debug interface file descriptor
 * @pathfd: Default path interface file descriptor
 * @no_kprobe: Whether or not kprobe is available
 * @buffer: Buffer used for the communication with VFS
 * @orig_path: Default path before running the tests
 * @module_loaded: Whether or not the kernel module has been loaded
 *
 * This structure contains the information shared within a test.
 */
FIXTURE(shared_data) {
	char base_dir[sizeof(BASE_DIR_TEMPLATE)];
	char digest_lists_dir[sizeof(BASE_DIR_TEMPLATE) +
			      sizeof(DIGEST_LISTS_SUBDIR)];
	int base_dirfd, digest_lists_dirfd, debugfd, pathfd, no_kprobe;
	char buffer[BUF_SIZE * 2];
	char orig_path[PATH_MAX];
	bool module_loaded;
};

/**
 * set_default_path - Set the default path
 * @self: Test shared state
 * @_metadata: Test metadata
 * @path: Default path to set
 * @path_len: Length of @path
 *
 * This function sets the default path from the passed buffer.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int set_default_path(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata,
			    const char *path, int path_len)
{
	int ret;

	(void)lseek(self->pathfd, 0, SEEK_SET);

	ret = write(self->pathfd, path, path_len);
	if (ret != path_len) {
		write_log("Failed to write to %s (%s)\n",
			  DIGEST_CACHE_PATH_INTERFACE, strerror(errno));
		return (ret >= 0) ? -EIO : -errno;
	}

	return 0;
}

/**
 * get_default_path - Get the default path
 * @self: Test shared state
 * @_metadata: Test metadata
 * @path: Buffer the current path is written into
 * @path_len: Length of @path
 *
 * This function gets the default path from the VFS and writes it into the
 * passed buffer.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int get_default_path(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata, char *path,
			    int path_len)
{
	int ret;

	(void)lseek(self->pathfd, 0, SEEK_SET);

	ret = read(self->pathfd, path, path_len - 1);
	if (ret < 0) {
		write_log("Failed to read the default path from %s (%s)\n",
			  DIGEST_CACHE_PATH_INTERFACE, strerror(errno));
		return -errno;
	}

	path[ret] = '\0';

	/* Strip newline from sysfs output. */
	strsep(&path, "\n");
	return 0;
}

/**
 * send_cmd - Send debugging command to the VFS
 * @self: Test shared state
 * @_metadata: Test metadata
 * @fmt: Command format
 * @...: Command format arguments
 *
 * This function writes the command with the passed format in the provided
 * buffer and sends the command to the VFS.
 *
 * Return: Zero on success, a negative value otherwise.
 */
__attribute__((__format__(__printf__, 3, 4)))
static int send_cmd(struct _test_data_shared_data *self,
		    struct __test_metadata *_metadata, const char *fmt, ...)
{
	va_list args;
	int ret, cmd_len;

	va_start(args, fmt);
	cmd_len = vsnprintf(self->buffer, sizeof(self->buffer), fmt, args);
	va_end(args);

	if (cmd_len < 0 || (size_t)cmd_len >= sizeof(self->buffer)) {
		write_log("Failed to set cmd\n");
		return -ENOSPC;
	}

	(void)lseek(self->debugfd, 0, SEEK_SET);

	ret = write(self->debugfd, self->buffer, cmd_len);
	if (ret != cmd_len)
		return (ret >= 0) ? -EIO : -errno;

	return 0;
}

/**
 * recv_cmd - Receive debugging command result from the VFS
 * @self: Test shared state
 * @_metadata: Test metadata
 * @buffer: Buffer the command result is written into
 * @buffer_len: Length of @buffer
 * @len: Length of the result (updated)
 *
 * This function reads the command result from the VFS and writes it into the
 * provided buffer.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int recv_cmd(struct _test_data_shared_data *self,
		    struct __test_metadata *_metadata, void *buffer,
		    size_t buffer_len, ssize_t *len)
{
	ssize_t ret;

	(void)lseek(self->debugfd, 0, SEEK_SET);

	ret = read(self->debugfd, buffer, buffer_len);
	if (ret == -1) {
		write_log("Failed to read from %s (%s)\n",
			  DIGEST_CACHE_DEBUG_INTERFACE, strerror(errno));
		return -EIO;
	}

	*len = ret;
	return 0;
}

/**
 * test_init - Test initialization
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function performs the initialization steps necessary to execute a test.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int test_init(struct _test_data_shared_data *self,
		     struct __test_metadata *_metadata)
{
	char *base_dir;
	unsigned int i;
	int ret, fd;

	self->base_dirfd = -1;
	self->digest_lists_dirfd = -1;
	self->debugfd = -1;
	self->pathfd = -1;

	/* Create the base directory. */
	ret = snprintf(self->base_dir, sizeof(self->base_dir),
		       BASE_DIR_TEMPLATE);
	if (ret < 0) {
		write_log("Failed to set self->base_dir\n");
		return -ENOSPC;
	}

	base_dir = mkdtemp(self->base_dir);
	if (!base_dir) {
		write_log("Failed to create %s temp directory (%s)\n",
			  self->base_dir, strerror(errno));
		return -errno;
	}

	/* Open base directory. */
	self->base_dirfd = open(self->base_dir, O_RDONLY | O_DIRECTORY);
	if (self->base_dirfd == -1) {
		write_log("Failed to access %s temp directory (%s)\n",
			  self->base_dir, strerror(errno));
		return -errno;
	}

	/* Create the digest_lists subdirectory. */
	ret = snprintf(self->digest_lists_dir, sizeof(self->digest_lists_dir),
		       "%s/%s", self->base_dir, DIGEST_LISTS_SUBDIR);
	if (ret < 0) {
		write_log("Failed to set self->digest_lists_dir\n");
		return -ENOSPC;
	}

	ret = mkdirat(self->base_dirfd, DIGEST_LISTS_SUBDIR, 0700);
	if (ret < 0) {
		write_log("Failed to create %s subdir in %s (%s)\n",
			  DIGEST_LISTS_SUBDIR, self->base_dir,
			  strerror(errno));
		return -errno;
	}

	self->digest_lists_dirfd = openat(self->base_dirfd, DIGEST_LISTS_SUBDIR,
					  O_RDONLY | O_DIRECTORY);
	if (self->digest_lists_dirfd == -1) {
		write_log("Failed to open %s subdir in %s (%s)\n",
			  DIGEST_LISTS_SUBDIR, self->base_dir,
			  strerror(errno));
		return -errno;
	}

	fd = open("digest_cache_kern.ko", O_RDONLY);
	if (fd == -1) {
		write_log("Unable to open the test kernel module\n");
		return -errno;
	}

	ret = syscall(SYS_finit_module, fd, "", 0);
	if (ret == -1 && errno == EEXIST) {
		(void)syscall(SYS_delete_module, "digest_cache_kern", 0);

		ret = syscall(SYS_finit_module, fd, "", 0);
	}

	if (ret < 0)
		ret = -errno;

	close(fd);

	if (ret < 0) {
		write_log("Failed to load the test kernel module\n");
		return ret;
	}

	self->module_loaded = true;

	/* Open Integrity Digest Cache debug interface. */
	self->debugfd = open(DIGEST_CACHE_DEBUG_INTERFACE, O_RDWR, 0);
	if (self->debugfd == -1) {
		write_log("Failed to open %s (%s)\n",
			  DIGEST_CACHE_DEBUG_INTERFACE, strerror(errno));
		return -errno;
	}

	/* Open Integrity Digest Cache path interface. */
	self->pathfd = open(DIGEST_CACHE_PATH_INTERFACE, O_RDWR, 0);
	if (self->pathfd == -1) {
		write_log("Failed to open %s (%s)\n",
			  DIGEST_CACHE_PATH_INTERFACE, strerror(errno));
		return -errno;
	}

	/* Read the original path, to restore it at cleanup time. */
	ret = get_default_path(self, _metadata, self->orig_path,
			       sizeof(self->orig_path));
	if (ret < 0)
		return ret;

	/* Write the path of the digest lists directory. */
	ret = set_default_path(self, _metadata, self->digest_lists_dir,
			       strlen(self->digest_lists_dir));
	if (ret < 0)
		return ret;

	/* Ensure that no verifier is enabled at the beginning of a test. */
	for (i = 0; i < VERIF__LAST; i++) {
		ret = send_cmd(self, _metadata, "%s|%s",
			       commands_str[DIGEST_CACHE_DISABLE_VERIF],
			       verifs_str[i]);
		if (ret == -EOPNOTSUPP)
			self->no_kprobe = 1;
		else if (ret < 0)
			return ret;
	}

	/* Clear the temporary buffer. */
	memset(self->buffer, 0, sizeof(self->buffer));

	return 0;
}

FIXTURE_SETUP(shared_data)
{
	ASSERT_EQ(0, test_init(self, _metadata));
}

/**
 * test_cleanup - Test cleanup
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function performs the cleanup steps after executing a test.
 */
static void test_cleanup(struct _test_data_shared_data *self,
			 struct __test_metadata *_metadata)
{
	FTS *fts = NULL;
	FTSENT *ftsent;
	int fts_flags = (FTS_PHYSICAL | FTS_COMFOLLOW | FTS_NOCHDIR | FTS_XDEV);
	char *paths[FTS_ARGS] = { self->base_dir, NULL };
	unsigned int i;
	int ret;

	/* Close digest_lists subdirectory. */
	if (self->digest_lists_dirfd != -1)
		close(self->digest_lists_dirfd);

	/* Close base directory. */
	if (self->base_dirfd != -1)
		close(self->base_dirfd);

	/* Delete files and directories. */
	fts = fts_open(paths, fts_flags, NULL);
	while (fts && (ftsent = fts_read(fts))) {
		switch (ftsent->fts_info) {
		case FTS_D:
			fallthrough;
		case FTS_DP:
			ret = rmdir(ftsent->fts_accpath);
			if (ftsent->fts_info == FTS_DP && ret == -1)
				write_log("Failed to rmdir %s (%s)\n",
					  ftsent->fts_accpath, strerror(errno));
			break;
		case FTS_F:
			fallthrough;
		case FTS_SL:
			fallthrough;
		case FTS_SLNONE:
			fallthrough;
		case FTS_DEFAULT:
			ret = unlink(ftsent->fts_accpath);
			if (ret == -1)
				write_log("Failed to unlink %s (%s)\n",
					  ftsent->fts_accpath, strerror(errno));
			break;
		default:
			break;
		}
	}

	if (fts)
		fts_close(fts);

	/* Release digest cache reference, if the test was interrupted. */
	(void)send_cmd(self, _metadata, "%s", commands_str[DIGEST_CACHE_PUT]);

	/* Disable all the verifiers. */
	for (i = 0; i < VERIF__LAST; i++) {
		(void)send_cmd(self, _metadata, "%s|%s",
			       commands_str[DIGEST_CACHE_DISABLE_VERIF],
			       verifs_str[i]);
	}

	/* Restore the original default path. */
	(void)set_default_path(self, _metadata, self->orig_path,
			       strlen(self->orig_path));

	/* Close Integrity Digest Cache debug interface. */
	if (self->debugfd != -1)
		close(self->debugfd);

	/* Close Integrity Digest Cache path interface. */
	if (self->pathfd != -1)
		close(self->pathfd);

	if (self->module_loaded)
		(void)syscall(SYS_delete_module, "digest_cache_kern", 0);
}

FIXTURE_TEARDOWN(shared_data)
{
	test_cleanup(self, _metadata);
}

/**
 * _query_test - Perform a query of digests
 * @self: Test shared state
 * @_metadata: Test metadata
 * @filename: Name of the file with the digest list to use for the query
 * @algo: Digest algorithm
 * @digest_type: Digest type
 * @start_number: Start number set in the digest to query
 * @num_numbers: Number of numbers to query
 * @cmd: Debug command to execute
 *
 * This function performs a lookup with the digests containing the values in the
 * specified interval (@start_number and @num_numbers parameters), on the digest
 * cache whose digest list file name is set in @filename.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int _query_test(struct _test_data_shared_data *self,
		       struct __test_metadata *_metadata, const char *filename,
		       enum hash_algo algo, enum digest_cache_types digest_type,
		       unsigned int start_number, unsigned int num_numbers,
		       enum commands cmd)
{
	uint8_t digest[MAX_DIGEST_SIZE] = { 0 };
	char digest_str[MAX_DIGEST_SIZE * HEX_PER_BYTE + 1] = { 0 };
	int digest_len = hash_digest_size[algo];
	unsigned int i, val;
	int ret = 0;

	memcpy(digest, &start_number, sizeof(start_number));

	for (i = start_number; i < start_number + num_numbers; i++) {
		bin2hex(digest_str, digest, digest_len);

		ret = send_cmd(self, _metadata, "%s|%s/%s|%s:%s|%s",
			       commands_str[cmd], self->base_dir, filename,
			       hash_algo_name[algo], digest_str,
			       digest_cache_types[digest_type]);
		if (ret < 0)
			return ret;

		memcpy(&val, digest, sizeof(val));
		val++;
		memcpy(digest, &val, sizeof(val));
	}

	return 0;
}

/**
 * query_test - Perform a query of digests with lookup digest
 * @self: Test shared state
 * @_metadata: Test metadata
 * @filename: Name of the file with the digest list to use for the query
 * @algo: Digest algorithm
 * @digest_type: Digest type
 * @start_number: Start number set in the digest to query
 * @num_numbers: Number of numbers to query
 *
 * This function performs digests lookup with the DIGEST_CACHE_LOOKUP_DIGEST
 * command, which hides from the user retrying the lookup if
 * digest_cache_lookup_digest_noretry() returns -EAGAIN.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int query_test(struct _test_data_shared_data *self,
		      struct __test_metadata *_metadata, const char *filename,
		      enum hash_algo algo, enum digest_cache_types digest_type,
		      unsigned int start_number, unsigned int num_numbers)
{
	return _query_test(self, _metadata, filename, algo, digest_type,
			   start_number, num_numbers,
			   DIGEST_CACHE_LOOKUP_DIGEST);
}

/**
 * query_test_write - Perform a query of digests with a write in between
 * @self: Test shared state
 * @_metadata: Test metadata
 * @filename: Name of the file with the digest list to use for the query
 * @digest_list_filename: Digest list file name
 * @algo: Digest algorithm
 * @start_number: Start number set in the digest to query
 * @num_numbers: Number of numbers to query
 *
 * This function performs digests lookup by using the lower-level API, using
 * DIGEST_CACHE_GET to get a digest cache, DIGEST_CACHE_LOOKUP_DIGEST_NORETRY
 * to perform the query, and DIGEST_CACHE_PUT.
 *
 * This function also performs a write between the get and the lookup, to check
 * whether or not the lookup function returns -EAGAIN.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int query_test_write(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata,
			    const char *filename,
			    const char *digest_list_filename,
			    enum hash_algo algo, unsigned int start_number,
			    unsigned int num_numbers)
{
	int ret, fd;

	ret = send_cmd(self, _metadata, "%s|%s/%s",
		       commands_str[DIGEST_CACHE_GET], self->base_dir,
		       filename);
	if (ret < 0)
		return ret;

	fd = openat(self->digest_lists_dirfd, digest_list_filename, O_WRONLY);
	if (fd < 0) {
		write_log("Failed to open %s in %s directory (%s)\n",
			  digest_list_filename, self->digest_lists_dir,
			  strerror(errno));
		return -errno;
	}

	close(fd);

	ret = _query_test(self, _metadata, filename, algo,
			  DIGEST_CACHE_TYPE_CONTENT, start_number,
			  num_numbers, DIGEST_CACHE_LOOKUP_DIGEST_NORETRY);
	if (ret < 0)
		return ret;

	return send_cmd(self, _metadata, "%s", commands_str[DIGEST_CACHE_PUT]);
}

/**
 * query_test_rename - Perform a query of digests with a rename in between
 * @self: Test shared state
 * @_metadata: Test metadata
 * @filename: Name of the file with the digest list to use for the query
 * @digest_list_filename: Digest list file name
 * @algo: Digest algorithm
 * @start_number: Start number set in the digest to query
 * @num_numbers: Number of numbers to query
 *
 * This function performs digests lookup by using the lower-level API, using
 * DIGEST_CACHE_GET to get a digest cache, DIGEST_CACHE_LOOKUP_DIGEST_NORETRY
 * to perform the query, and DIGEST_CACHE_PUT.
 *
 * This function renames the digest lists directory, creates a new digest lists
 * directory with the same name as the renamed one, and moves the digest list
 * from the renamed directory to the new one.
 *
 * Then, this function checks whether or not the lookup function returns
 * -EAGAIN.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int query_test_rename(struct _test_data_shared_data *self,
			     struct __test_metadata *_metadata,
			     const char *filename,
			     const char *digest_list_filename,
			     enum hash_algo algo, unsigned int start_number,
			     unsigned int num_numbers)
{
	int ret, fd;

	ret = send_cmd(self, _metadata, "%s|%s/%s",
		       commands_str[DIGEST_CACHE_GET], self->base_dir,
		       filename);
	if (ret < 0)
		return ret;

	ret = renameat(self->base_dirfd, DIGEST_LISTS_SUBDIR, self->base_dirfd,
		       "renamed");
	if (ret < 0) {
		write_log("Failed to rename %s directory (%s)\n",
			  self->digest_lists_dir, strerror(errno));
		return -errno;
	}

	ret = mkdirat(self->base_dirfd, DIGEST_LISTS_SUBDIR, 0700);
	if (ret < 0) {
		write_log("Failed to create %s subdir in %s (%s)\n",
			  DIGEST_LISTS_SUBDIR, self->base_dir, strerror(errno));
		return -errno;
	}

	fd = openat(self->base_dirfd, DIGEST_LISTS_SUBDIR, O_RDONLY, 0);
	if (fd < 0) {
		write_log("Failed to obtain a file desc for %s/%s (%s)\n",
			  self->base_dir, DIGEST_LISTS_SUBDIR, strerror(errno));
		return -errno;
	}

	ret = renameat(self->digest_lists_dirfd, digest_list_filename, fd,
		       digest_list_filename);

	close(fd);

	if (ret < 0) {
		write_log("Failed to rename %s (%s)\n", digest_list_filename,
			  strerror(errno));
		return -errno;
	}

	ret = _query_test(self, _metadata, filename, algo,
			  DIGEST_CACHE_TYPE_CONTENT, start_number, num_numbers,
			  DIGEST_CACHE_LOOKUP_DIGEST_NORETRY);
	if (ret < 0)
		return ret;

	return send_cmd(self, _metadata, "%s", commands_str[DIGEST_CACHE_PUT]);
}

/**
 * test_parser - Test a digest list parser
 * @self: Test shared state
 * @_metadata: Test metadata
 * @digest_list_filename: Digest list file name
 * @filename: Name of the file with the digest list to use for the query
 * @algo: Digest algorithm
 * @digest_type_gen: Digest type used for digest list generation
 * @digest_type_query: Digest type used for digest list query
 * @start_number: Start number set in the digest to query
 * @num_numbers: Number of numbers to query
 * @failure: Digest list failure to inject
 *
 * This function generates a tlv digest list, creates a file and connects it to
 * the generated digest list, performs a query with the digests containing a
 * number in the specified interval, and deletes both the digest list and the
 * file.
 *
 * This function sets the expected result of query_test() depending whether or
 * not a failure is being injected. The test is successful if the return value
 * of query_test() matches the expected return value.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int test_parser(struct _test_data_shared_data *self,
		       struct __test_metadata *_metadata,
		       const char *digest_list_filename,
		       const char *filename, enum hash_algo algo,
		       enum digest_cache_types digest_type_gen,
		       enum digest_cache_types digest_type_query,
		       unsigned int start_number, unsigned int num_numbers,
		       unsigned int failure)
{
	int expected_ret = (failure != 0 ||
			    digest_type_gen != digest_type_query) ? -ENOENT : 0;
	int ret = -ENOENT;

	if (strncmp(digest_list_filename, TLV_FILE_PREFIX,
		    sizeof(TLV_FILE_PREFIX) - 1) == 0) {
		ret = gen_tlv_list_seq(self->digest_lists_dirfd,
				       digest_list_filename, algo,
				       digest_type_gen, start_number,
				       num_numbers, failure);
	}

	if (ret < 0) {
		write_log("Failed to generate digest list %s/%s (%s)\n",
			  self->digest_lists_dir, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = create_file(self->base_dirfd, filename, digest_list_filename);
	if (ret < 0) {
		write_log("Failed to create %s/%s linked to %s (%s)\n",
			  self->base_dir, filename, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = query_test(self, _metadata, filename, algo, digest_type_query,
			 start_number, num_numbers);
	if (ret != expected_ret) {
		write_log("query_test() returned unexpected result, expected: %d, returned: %d\n",
			  expected_ret, ret);
		return -EINVAL;
	}

	ret = unlinkat(self->digest_lists_dirfd, digest_list_filename, 0);
	if (ret == -1) {
		write_log("Failed to unlink %s/%s (%s)\n",
			  self->digest_lists_dir, digest_list_filename,
			  strerror(errno));
		return -errno;
	}

	ret = unlinkat(self->base_dirfd, filename, 0);
	if (ret == -1) {
		write_log("Failed to unlink %s/%s (%s)\n",
			  self->base_dir, filename, strerror(errno));
		ret = -errno;
	}

	return ret;
}

/**
 * tlv_parser_ok - Test tlv digest list parser without failures
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function checks that the tlv parser correctly parses the digest list
 * by performing a query of digests containing a number in the interval
 * provided. For this test, no failure is injected.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int tlv_parser_ok(struct _test_data_shared_data *self,
			 struct __test_metadata *_metadata)
{
	enum hash_algo algo;
	int ret;

	/* Test every known algorithm. */
	for (algo = 0; algo < HASH_ALGO__LAST; algo++) {
		ret = test_parser(self, _metadata, "tlv-digest_list", "file",
				  algo, DIGEST_CACHE_TYPE_CONTENT,
				  DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
				  DIGEST_NUM_NUMBERS_5, TLV_NO_FAILURE);
		if (ret < 0)
			return ret;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, tlv_parser_ok)

/**
 * tlv_parser_error - Test tlv digest list parser with failures
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function checks that the tlv parser detects the failures injected
 * during the generation of the digest lists.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int tlv_parser_error(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata)
{
	enum tlv_failures failure;
	int ret;

	/* Test every failure. */
	for (failure = 0; failure < TLV_FAILURE__LAST; failure++) {
		ret = test_parser(self, _metadata, "tlv-digest_list", "file",
				  HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
				  DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
				  DIGEST_NUM_NUMBERS_1, failure);
		if (ret < 0)
			return ret;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, tlv_parser_error)

/**
 * tlv_digest_type_check - Test digest list query with digest type combinations
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function ensures that the digest type is taken into account in a query,
 * by generating a digest list and querying its digest with all the possible
 * combinations of the first two digest types (content and fsverity).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int tlv_digest_type_check(struct _test_data_shared_data *self,
				 struct __test_metadata *_metadata)
{
	int ret;

	ret = test_parser(self, _metadata, "tlv-digest_list", "file",
			  HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			  DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
			  DIGEST_NUM_NUMBERS_1, TLV_NO_FAILURE);
	if (ret < 0)
		return ret;

	ret = test_parser(self, _metadata, "tlv-digest_list", "file",
			  HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			  DIGEST_CACHE_TYPE_FSVERITY, DIGEST_NUM_0,
			  DIGEST_NUM_NUMBERS_1, TLV_NO_FAILURE);
	if (ret < 0)
		return ret;

	ret = test_parser(self, _metadata, "tlv-digest_list", "file",
			  HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_FSVERITY,
			  DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
			  DIGEST_NUM_NUMBERS_1, TLV_NO_FAILURE);
	if (ret < 0)
		return ret;

	ret = test_parser(self, _metadata, "tlv-digest_list", "file",
			  HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_FSVERITY,
			  DIGEST_CACHE_TYPE_FSVERITY, DIGEST_NUM_0,
			  DIGEST_NUM_NUMBERS_1, TLV_NO_FAILURE);
	if (ret < 0)
		return ret;

	return 0;
}

TEST_F_CUSTOM(shared_data, tlv_digest_type_check)

/**
 * test_default_path - Test querying digest cache built from default path
 * @self: Test shared state
 * @_metadata: Test metadata
 * @file: Whether or not the default path is a file or directory
 *
 * This function checks that digests query can be successfully performed when
 * building a digest cache from the default path, either file or directory.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int test_default_path(struct _test_data_shared_data *self,
			     struct __test_metadata *_metadata, bool file)
{
	ssize_t path_len;
	char *path;
	int ret;

	if (file) {
		path_len = asprintf(&path, "%s/%s/tlv-digest_list",
				    self->base_dir, DIGEST_LISTS_SUBDIR);
		if (path_len == -1) {
			write_log("Failed to set path\n");
			return -ENOMEM;
		}

		ret = set_default_path(self, _metadata, path, path_len);

		free(path);

		if (ret < 0)
			return ret;
	}

	ret = gen_tlv_list_seq(self->digest_lists_dirfd, "tlv-digest_list",
			       HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			       DIGEST_NUM_0, DIGEST_NUM_NUMBERS_1,
			       TLV_NO_FAILURE);
	if (ret < 0) {
		write_log("Failed to generate digest list %s/tlv-digest_list (%s)\n",
			  self->digest_lists_dir, strerror(-ret));
		return ret;
	}

	ret = create_file(self->base_dirfd, "file", NULL);
	if (ret < 0) {
		write_log("Failed to create %s/file linked to NULL (%s)\n",
			  self->base_dir, strerror(-ret));
		return ret;
	}

	ret = query_test(self, _metadata, "file", HASH_ALGO_SHA256,
			 DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
			 DIGEST_NUM_NUMBERS_1);
	if (ret < 0) {
		write_log("query_test() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	return ret;
}

/**
 * default_path_file - Test querying digest cache built from default path (file)
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function checks that digests query can be successfully performed when
 * building a digest cache from the default path, which points to the digest
 * list (file).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int default_path_file(struct _test_data_shared_data *self,
			     struct __test_metadata *_metadata)
{
	return test_default_path(self, _metadata, true);
}

TEST_F_CUSTOM(shared_data, default_path_file)

/**
 * default_path_dir - Test querying digest cache built from default path (dir)
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function checks that digests query can be successfully performed when
 * building a digest cache from the default path, which points to the digest
 * list directory.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int default_path_dir(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata)
{
	return test_default_path(self, _metadata, false);
}

TEST_F_CUSTOM(shared_data, default_path_dir)

/**
 * test_file_changes - Test querying digest cache before/after file changes
 * @self: Test shared state
 * @_metadata: Test metadata
 * @change: Type of change
 *
 * This function first ensures that the digests query is successful after the
 * generation of the digest list. Then, it performs the desired file change
 * and verifies that the digests query fails (except for removexattr, since
 * the digests query succeeds by falling back on the directory digest cache).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int test_file_changes(struct _test_data_shared_data *self,
			     struct __test_metadata *_metadata,
			     enum file_changes change)
{
	char digest_list_filename[] = "tlv-digest_list";
	char digest_list_filename_new[] = "tlv-digest_list6";
	char digest_list_filename_xattr[] = "tlv-digest_list7";
	char digest_list_path[sizeof(self->digest_lists_dir) +
			      sizeof(digest_list_filename)];
	const char *test_str = "1234";
	int ret, fd;

	ret = gen_tlv_list_seq(self->digest_lists_dirfd, digest_list_filename,
			       HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			       DIGEST_NUM_0, DIGEST_NUM_NUMBERS_1,
			       TLV_NO_FAILURE);
	if (ret < 0) {
		write_log("Failed to generate digest list %s/%s (%s)\n",
			  self->digest_lists_dir, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = create_file(self->base_dirfd, "file", digest_list_filename);
	if (ret < 0) {
		write_log("Failed to create %s/file linked to %s (%s)\n",
			  self->base_dir, digest_list_filename, strerror(-ret));
		return ret;
	}

	ret = query_test(self, _metadata, "file", HASH_ALGO_SHA256,
			 DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
			 DIGEST_NUM_NUMBERS_1);
	if (ret < 0) {
		write_log("query_test() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	switch (change) {
	case FILE_WRITE:
		fd = openat(self->digest_lists_dirfd, digest_list_filename,
			    O_WRONLY);
		if (fd == -1) {
			write_log("Failed to open %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  strerror(errno));
			return -errno;
		}

		ret = write(fd, test_str, strlen(test_str));
		if (ret != (int)strlen(test_str)) {
			write_log("Failed to write to %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  strerror(errno));
			return (ret >= 0) ? -EIO : -errno;
		}

		close(fd);
		break;
	case FILE_TRUNCATE:
		ret = snprintf(digest_list_path, sizeof(digest_list_path),
			       "%s/%s", self->digest_lists_dir,
			       digest_list_filename);
		if (ret < 0) {
			write_log("Failed to set digest_list_path\n");
			return -ENOSPC;
		}

		ret = truncate(digest_list_path, TRUNCATE_OFFSET);
		if (ret == -1) {
			write_log("Failed to truncate %s (%s)\n",
				  digest_list_path, strerror(errno));
			return -errno;
		}
		break;
	case FILE_FTRUNCATE:
		fd = openat(self->digest_lists_dirfd, digest_list_filename,
			    O_WRONLY);
		if (fd == -1) {
			write_log("Failed to open %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  strerror(errno));
			return -errno;
		}

		ret = ftruncate(fd, TRUNCATE_OFFSET);
		if (ret == -1) {
			write_log("Failed to truncate %s/%s at offset %u (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  TRUNCATE_OFFSET, strerror(errno));
			return -errno;
		}

		close(fd);
		break;
	case FILE_UNLINK:
		ret = unlinkat(self->digest_lists_dirfd, digest_list_filename,
			       0);
		if (ret == -1) {
			write_log("Failed to unlink %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  strerror(errno));
			return -errno;
		}

		break;
	case FILE_RENAME:
		ret = renameat(self->digest_lists_dirfd, digest_list_filename,
			       self->digest_lists_dirfd,
			       digest_list_filename_new);
		if (ret == -1) {
			write_log("Failed to rename %s/%s to %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  self->digest_lists_dir,
				  digest_list_filename_new, strerror(errno));
			return -errno;
		}

		break;
	case FILE_SETXATTR:
		fd = openat(self->base_dirfd, "file", O_WRONLY);
		if (fd == -1) {
			write_log("Failed to open %s/file (%s)\n",
				  self->base_dir, strerror(errno));
			return -errno;
		}

		ret = fsetxattr(fd, XATTR_NAME_DIGEST_LIST,
				digest_list_filename_xattr,
				strlen(digest_list_filename_xattr) + 1, 0);
		if (ret == -1) {
			write_log("Failed to set xattr %s to %s/file (%s)\n",
				  XATTR_NAME_DIGEST_LIST, self->base_dir,
				  strerror(errno));
			return -errno;
		}
		close(fd);
		break;
	case FILE_REMOVEXATTR:
		fd = openat(self->base_dirfd, "file", O_WRONLY);
		if (fd == -1) {
			write_log("Failed to open %s/file (%s)\n",
				  self->base_dir, strerror(errno));
			return -errno;
		}

		ret = fremovexattr(fd, XATTR_NAME_DIGEST_LIST);
		if (ret == -1) {
			write_log("Failed to remove xattr %s from %s/file (%s)\n",
				  XATTR_NAME_DIGEST_LIST, self->base_dir,
				  strerror(errno));
			return -errno;
		}
		close(fd);

		/*
		 * Removing trusted.digest_cache.list does not cause a failure,
		 * the digest can be still retrieved via directory lookup.
		 */
		ret = query_test(self, _metadata, "file", HASH_ALGO_SHA256,
				 DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
				 DIGEST_NUM_NUMBERS_1);
		if (ret < 0) {
			write_log("query_test() returned unexpected result, expected: %d, returned: %d\n",
				  0, ret);
			ret = -EINVAL;
		}

		return ret;
	default:
		break;
	}

	ret = query_test(self, _metadata, "file", HASH_ALGO_SHA256,
			 DIGEST_CACHE_TYPE_CONTENT, DIGEST_NUM_0,
			 DIGEST_NUM_NUMBERS_1);
	if (ret == 0) {
		write_log("query_test() returned unexpected result, expected: != %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	return 0;
}

/**
 * file_reset - Test digest cache reset due to file changes
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function calls test_file_changes() to ensure that all the types of
 * file changes are successfully detected.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int file_reset(struct _test_data_shared_data *self,
		      struct __test_metadata *_metadata)
{
	enum file_changes change;
	int ret;

	/* Test for every file change. */
	for (change = 0; change < FILE_CHANGE__LAST; change++) {
		ret = test_file_changes(self, _metadata, change);
		if (ret < 0)
			return ret;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, file_reset)

/**
 * file_reset_write - Test file digest cache reset with file write
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function calls query_test_write() to ensure that the digests lookup
 * fails if a digest list is modified between the digest cache get and
 * lookup noretry get.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int file_reset_write(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata)
{
	char digest_list_filename[] = "tlv-digest_list";
	int ret;

	ret = gen_tlv_list_seq(self->digest_lists_dirfd, digest_list_filename,
			       HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			       DIGEST_NUM_0, DIGEST_NUM_NUMBERS_1,
			       TLV_NO_FAILURE);
	if (ret < 0) {
		write_log("Failed to generate digest list %s/%s (%s)\n",
			  self->digest_lists_dir, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = create_file(self->base_dirfd, "file", digest_list_filename);
	if (ret < 0) {
		write_log("Failed to create %s/file linked to %s (%s)\n",
			  self->base_dir, digest_list_filename, strerror(-ret));
		return ret;
	}

	ret = query_test_write(self, _metadata, "file", digest_list_filename,
			       HASH_ALGO_SHA256, DIGEST_NUM_0,
			       DIGEST_NUM_NUMBERS_1);
	if (ret != -EAGAIN) {
		write_log("query_test_write() returned unexpected result, expected: %d, returned: %d\n",
			  -EAGAIN, ret);
		return -EINVAL;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, file_reset_write)

/**
 * query_test_revalidate - Test file digest cache revalidation
 * @self: Test shared state
 * @_metadata: Test metadata
 * @revalidate_change: Change to make before revalidation
 * @revalidate: Whether or not revalidation is requested (updated)
 *
 * This function performs a digest lookup, executes the revalidation change
 * passed as argument, and determines if revalidation is requested.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int query_test_revalidate(struct _test_data_shared_data *self,
				 struct __test_metadata *_metadata,
				 enum revalidate_changes revalidate_change,
				 bool *revalidate)
{
	char digest_list_filename[] = "tlv-digest_list";
	uint8_t digest[MAX_DIGEST_SIZE] = { 0 };
	char digest_str[MAX_DIGEST_SIZE * HEX_PER_BYTE + 1] = { 0 };
	unsigned int start_number = DIGEST_NUM_0;
	enum hash_algo algo = HASH_ALGO_SHA256;
	int ret, fd;

	*revalidate = false;

	ret = gen_tlv_list_seq(self->digest_lists_dirfd, digest_list_filename,
			       algo, DIGEST_CACHE_TYPE_CONTENT, start_number,
			       DIGEST_NUM_NUMBERS_1, TLV_NO_FAILURE);
	if (ret < 0) {
		write_log("Failed to generate digest list %s/%s (%s)\n",
			  self->digest_lists_dir, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = create_file(self->base_dirfd, "file",
			  (revalidate_change == REVALIDATE_REMOVEXATTR ?
			  digest_list_filename : NULL));
	if (ret < 0) {
		write_log("Failed to create %s/file (%s)\n", self->base_dir,
			  strerror(-ret));
		return ret;
	}

	memcpy(digest, &start_number, sizeof(start_number));
	bin2hex(digest_str, digest, hash_digest_size[algo]);

	ret = send_cmd(self, _metadata, "%s|%s/file|%s:%s|%s",
		       commands_str[DIGEST_CACHE_LOOKUP_DIGEST], self->base_dir,
		       hash_algo_name[algo], digest_str,
		       digest_cache_types[DIGEST_CACHE_TYPE_CONTENT]);
	if (ret < 0)
		return ret;

	switch (revalidate_change) {
	case REVALIDATE_NO_CHANGE:
		break;
	case REVALIDATE_SETXATTR:
		fallthrough;
	case REVALIDATE_REMOVEXATTR:
		fallthrough;
	case REVALIDATE_CHMOD:
		fd = openat(self->base_dirfd, "file", O_WRONLY);
		if (fd == -1) {
			write_log("Failed to open %s/file (%s)\n",
				  self->base_dir, strerror(errno));
			return -errno;
		}

		if (revalidate_change == REVALIDATE_SETXATTR)
			ret = fsetxattr(fd, XATTR_NAME_DIGEST_LIST,
					digest_list_filename,
					strlen(digest_list_filename) + 1, 0);
		else if (revalidate_change == REVALIDATE_REMOVEXATTR)
			ret = fremovexattr(fd, XATTR_NAME_DIGEST_LIST);
		else
			ret = fchmod(fd, 0644);

		if (ret == -1)
			ret = -errno;

		close(fd);

		if (ret < 0)
			return ret;

		break;
	case REVALIDATE_NEW_DIR_ENTRY:
		fd = openat(self->digest_lists_dirfd, "new",
			    O_WRONLY | O_CREAT, 0600);
		if (fd == -1) {
			write_log("Failed to open %s/new (%s)\n",
				  self->digest_lists_dir, strerror(errno));
			return -errno;
		}

		close(fd);
		ret = unlinkat(self->digest_lists_dirfd, "new", 0);
		if (ret == -1)
			return -errno;

		break;
	case REVALIDATE_RESET:
		fd = openat(self->digest_lists_dirfd, digest_list_filename,
			    O_WRONLY, 0);
		if (fd == -1) {
			write_log("Failed to open %s/%s for writing (%s)\n",
				  self->digest_lists_dir,
				  digest_list_filename, strerror(errno));
			return -errno;
		}

		close(fd);
		break;
	default:
		break;
	}

	ret = send_cmd(self, _metadata, "%s",
		       commands_str[DIGEST_CACHE_LOOKUP_REVALIDATE]);
	if (ret == -EAGAIN) {
		*revalidate = true;
		ret = 0;
	}

	if (ret < 0)
		return ret;

	ret = unlinkat(self->base_dirfd, "file", 0);
	if (ret == -1)
		return -errno;

	return 0;
}

/**
 * file_revalidate - Test file digest cache revalidation
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function calls query_test_revalidate() and ensures that revalidation
 * is requested as expected.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int file_revalidate(struct _test_data_shared_data *self,
			   struct __test_metadata *_metadata)
{
	bool expected_revalidates[REVALIDATE__LAST] = {
		[REVALIDATE_NO_CHANGE] = false,
		[REVALIDATE_SETXATTR] = true,
		[REVALIDATE_REMOVEXATTR] = true,
		[REVALIDATE_NEW_DIR_ENTRY] = false,
		[REVALIDATE_RESET] = true,
		[REVALIDATE_CHMOD] = true,
	};
	bool revalidate;
	unsigned int i;
	int ret;

	for (i = 0; i < REVALIDATE__LAST; i++) {
		ret = query_test_revalidate(self, _metadata, i, &revalidate);
		if (ret < 0)
			return ret;

		if (revalidate != expected_revalidates[i]) {
			write_log("Revalidate mismatch, current: %u, expected: %u\n",
				  revalidate, expected_revalidates[i]);
			return -EINVAL;
		}
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, file_revalidate)

/**
 * query_test_with_failures - Perform a query with deleted files as failures
 * @self: Test shared state
 * @_metadata: Test metadata
 * @start_number: Start number set in the digest to query
 * @num_numbers: Number of numbers to query
 * @removed: Array of digest lists that have been removed
 * @num_removed: Number of elements of @removed
 *
 * This function performs a digest lookup for the specified number interval.
 * Each digest list contains a digest with the same number that is used as
 * prefix and suffix of the digest list file name.
 *
 * The query should succeed unless the number used as prefix/suffix of the
 * digest list file name is found in the @removed array (the digest list is
 * deleted on purpose). In that case, the expected return value for query_test()
 * is -ENOENT.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int query_test_with_failures(struct _test_data_shared_data *self,
				    struct __test_metadata *_metadata,
				    unsigned int start_number,
				    unsigned int num_numbers,
				    unsigned int *removed,
				    unsigned int num_removed)
{
	char filename[NAME_MAX + 1];
	unsigned int i, j;
	int ret, expected_ret;

	for (i = start_number; i < start_number + num_numbers; i++) {
		expected_ret = 0;

		for (j = 0; j < num_removed; j++) {
			if (removed[j] == i) {
				expected_ret = -ENOENT;
				break;
			}
		}

		ret = snprintf(filename, sizeof(filename), "file%u", i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = query_test(self, _metadata, filename, HASH_ALGO_SHA256,
				 DIGEST_CACHE_TYPE_CONTENT, i, 1);
		if (ret != expected_ret) {
			write_log("query_test() returned unexpected result, expected: %d, returned: %d\n",
				  expected_ret, ret);
			return -EINVAL;
		}
	}

	return 0;
}

/**
 * dir_reset - Test directory digest cache reset with directory changes
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function first ensures that the digests lookup works on a directory
 * with the desired digest lists generated. Then, it progressively starts to
 * make changes in the directory and ensures that the query succeeds for the
 * digest lists that are still present in the directory.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int dir_reset(struct _test_data_shared_data *self,
		     struct __test_metadata *_metadata)
{
	char filename[NAME_MAX + 1];
	unsigned int i, removed[DIR_NUM_FILES];
	int ret;

	for (i = 0; i < DIR_NUM_FILES; i++) {
		ret = snprintf(filename, sizeof(filename), "file%u", i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = create_file(self->base_dirfd, filename, NULL);
		if (ret < 0) {
			write_log("Failed to create %s/%s linked to NULL (%s)\n",
				  self->base_dir, filename, strerror(-ret));
			return ret;
		}

		ret = snprintf(filename, sizeof(filename), "tlv-digest_list%u",
			       i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = gen_tlv_list_seq(self->digest_lists_dirfd, filename,
				       HASH_ALGO_SHA256,
				       DIGEST_CACHE_TYPE_CONTENT, i, 1,
				       TLV_NO_FAILURE);
		if (ret < 0) {
			write_log("Failed to generate digest list %s/%s (%s)\n",
				  self->digest_lists_dir, filename,
				  strerror(-ret));
			return ret;
		}
	}

	ret = query_test_with_failures(self, _metadata, 0, DIR_NUM_FILES,
				       removed, 0);
	if (ret < 0) {
		write_log("query_test_with_failures() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	ret = unlinkat(self->digest_lists_dirfd,
		       "tlv-digest_list" DIR_FIRST_REMOVED_STR, 0);
	if (ret == -1) {
		write_log("Failed to unlink %s/%s (%s)\n",
			  self->digest_lists_dir,
			  "tlv-digest_list" DIR_FIRST_REMOVED_STR,
			  strerror(errno));
		return -errno;
	}

	removed[0] = DIR_FIRST_REMOVED;

	ret = query_test_with_failures(self, _metadata, 0, DIR_NUM_FILES,
				       removed, 1);
	if (ret < 0) {
		write_log("query_test_with_failures() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	ret = renameat(self->digest_lists_dirfd,
		       "tlv-digest_list" DIR_SECOND_REMOVED_STR,
		       self->base_dirfd,
		       "tlv-digest_list" DIR_SECOND_REMOVED_STR);
	if (ret == -1) {
		write_log("Failed to rename %s/%s to %s/%s (%s)\n",
			  self->digest_lists_dir,
			  "tlv-digest_list" DIR_SECOND_REMOVED_STR,
			  self->base_dir,
			  "tlv-digest_list" DIR_SECOND_REMOVED_STR,
			  strerror(errno));
		return -errno;
	}

	removed[1] = DIR_SECOND_REMOVED;

	ret = query_test_with_failures(self, _metadata, 0, DIR_NUM_FILES,
				       removed, DIR_NUM_REMOVED);
	if (ret < 0) {
		write_log("query_test_with_failures() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	ret = renameat(self->base_dirfd,
		       "tlv-digest_list" DIR_SECOND_REMOVED_STR,
		       self->digest_lists_dirfd,
		       "tlv-digest_list" DIR_SECOND_REMOVED_STR);
	if (ret == -1) {
		write_log("Failed to rename %s/%s to %s/%s (%s)\n",
			  self->base_dir,
			  "tlv-digest_list" DIR_SECOND_REMOVED_STR,
			  self->digest_lists_dir,
			  "tlv-digest_list" DIR_SECOND_REMOVED_STR,
			strerror(errno));
		return -errno;
	}

	ret = query_test_with_failures(self, _metadata, 0, DIR_NUM_FILES,
				       removed, 1);
	if (ret < 0) {
		write_log("query_test_with_failures() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	ret = create_file(self->base_dirfd, "file" DIR_NUM_FILES_STR, NULL);
	if (ret < 0) {
		write_log("Failed to create %s/%s linked to NULL (%s)\n",
			  self->base_dir, "file" DIR_NUM_FILES_STR,
			  strerror(-ret));
		return ret;
	}

	ret = gen_tlv_list_seq(self->digest_lists_dirfd,
			       "tlv-digest_list" DIR_NUM_FILES_STR,
			       HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			       DIR_NUM_FILES, 1, TLV_NO_FAILURE);
	if (ret < 0) {
		write_log("Failed to generate digest list %s/%s (%s)\n",
			  self->digest_lists_dir,
			  "tlv-digest_list" DIR_NUM_FILES_STR, strerror(-ret));
		return ret;
	}

	ret = query_test_with_failures(self, _metadata, 0, DIR_NUM_FILES + 1,
				       removed, 1);
	if (ret < 0) {
		write_log("query_test_with_failures() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, dir_reset)

/**
 * dir_move - Test directory digest cache reset with directory move
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function generates a digest list and swaps the current digest lists
 * directory with another and moves the generated digest list from the old
 * directory to the new one.
 *
 * This function ensures that the lookup on the directory returns an error,
 * despite there is in the filesystem a directory with the same path and
 * content, but the actual directory inode changed.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int dir_move(struct _test_data_shared_data *self,
		    struct __test_metadata *_metadata)
{
	char digest_list_filename[] = "tlv-digest_list";
	int ret;

	ret = gen_tlv_list_seq(self->digest_lists_dirfd, digest_list_filename,
			       HASH_ALGO_SHA256, DIGEST_CACHE_TYPE_CONTENT,
			       DIGEST_NUM_0, DIGEST_NUM_NUMBERS_1,
			       TLV_NO_FAILURE);
	if (ret < 0) {
		write_log("Failed to generate digest list %s/%s (%s)\n",
			  self->digest_lists_dir, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = create_file(self->base_dirfd, "file", NULL);
	if (ret < 0) {
		write_log("Failed to create %s/file linked to NULL (%s)\n",
			  self->base_dir, strerror(-ret));
		return ret;
	}

	ret = query_test_rename(self, _metadata, "file", digest_list_filename,
				HASH_ALGO_SHA256, DIGEST_NUM_0,
				DIGEST_NUM_NUMBERS_1);
	if (ret != -EAGAIN) {
		write_log("query_test_rename() returned unexpected result, expected: %d, returned: %d\n",
			  -EAGAIN, ret);
		return -EINVAL;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, dir_move)

/**
 * _check_verif_data - Test verification data with the filenames verifier
 * @self: Test shared state
 * @_metadata: Test metadata
 * @digest_list_filename: Digest list file name
 * @num: Number in the digest to query
 * @algo: Digest algorithm
 *
 * This function performs a digest lookup and checks whether or not the found
 * digest cache has the correct digest list file name attached (the 'filenames'
 * verifier was enabled before the digest cache was created).
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int _check_verif_data(struct _test_data_shared_data *self,
			     struct __test_metadata *_metadata,
			     char *digest_list_filename, unsigned int num,
			     enum hash_algo algo)
{
	char digest_list_filename_debug[NAME_MAX + 1];
	char number[UINT64_STRLEN_NUL];
	uint8_t digest[MAX_DIGEST_SIZE] = { 0 };
	char digest_str[MAX_DIGEST_SIZE * HEX_PER_BYTE + 1] = { 0 };
	unsigned long num_digest_cache;
	ssize_t len;
	int ret;

	memcpy(digest, &num, sizeof(num));

	bin2hex(digest_str, digest, hash_digest_size[algo]);

	ret = send_cmd(self, _metadata, "%s|%s/file|%s:%s|%s",
		       commands_str[DIGEST_CACHE_LOOKUP_DIGEST], self->base_dir,
		       hash_algo_name[algo], digest_str,
		       digest_cache_types[DIGEST_CACHE_TYPE_CONTENT]);
	if (ret < 0)
		return ret;

	ret = send_cmd(self, _metadata, "%s|%s",
		       commands_str[DIGEST_CACHE_SET_VERIF],
		       verifs_str[VERIF_FILENAME]);
	if (ret < 0)
		return ret;

	ret = recv_cmd(self, _metadata, digest_list_filename_debug,
		       sizeof(digest_list_filename_debug) - 1, &len);
	if (ret < 0)
		return ret;

	digest_list_filename_debug[len] = '\0';

	if (strcmp(digest_list_filename, digest_list_filename_debug)) {
		write_log("Digest list filenames mismatch: expected: %s, debug: %s\n",
			  digest_list_filename, digest_list_filename_debug);
		return -EINVAL;
	}

	ret = send_cmd(self, _metadata, "%s|%s",
		       commands_str[DIGEST_CACHE_SET_VERIF],
		       verifs_str[VERIF_NUMBER]);
	if (ret < 0)
		return ret;

	ret = recv_cmd(self, _metadata, number, sizeof(number) - 1, &len);
	if (ret < 0)
		return ret;

	number[len] = '\0';

	num_digest_cache = strtoul(number, NULL, 0);
	if (num_digest_cache != num) {
		write_log("Digest list number mismatch: expected: %u, digest cache: %lu\n",
			  num, num_digest_cache);
		return -EINVAL;
	}

	return 0;
}

/**
 * check_verif_data - Test verification data with the filenames verifier
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function generates several digest lists and checks the verification
 * data first by doing a digest lookup on the file digest cache directly
 * (by setting the digest list in the trusted.digest_cache.list xattr of file),
 * and then by doing a digest lookup on the directory.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int check_verif_data(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata)
{
	char digest_list_filename[NAME_MAX + 1];
	int ret, i;

	ret = send_cmd(self, _metadata, "%s|%s",
		       commands_str[DIGEST_CACHE_ENABLE_VERIF],
		       verifs_str[VERIF_FILENAME]);
	if (ret < 0)
		return ret;

	ret = send_cmd(self, _metadata, "%s|%s",
		       commands_str[DIGEST_CACHE_ENABLE_VERIF],
		       verifs_str[VERIF_NUMBER]);
	if (ret < 0)
		return ret;

	/*
	 * Reverse order is intentional, so that directory entries are created
	 * in the opposite order as when they are searched (when prefetching is
	 * requested).
	 */
	for (i = NUM_DIGEST_LISTS_PREFETCH; i >= 0; i--) {
		ret = snprintf(digest_list_filename,
			       sizeof(digest_list_filename),
			       "%d-tlv-digest_list%d", i, i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = gen_tlv_list_seq(self->digest_lists_dirfd,
				       digest_list_filename,
				       HASH_ALGO_SHA256,
				       DIGEST_CACHE_TYPE_CONTENT, i, 1,
				       TLV_NO_FAILURE);
		if (ret < 0) {
			write_log("Failed to generate digest list %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  strerror(-ret));
			return ret;
		}

		ret = create_file(self->base_dirfd, "file",
				  digest_list_filename);
		if (ret < 0) {
			write_log("Failed to create %s/file linked to %s (%s)\n",
				  self->base_dir, digest_list_filename,
				  strerror(-ret));
			return ret;
		}

		/* Perform the test with the digest list set in the xattr. */
		ret = _check_verif_data(self, _metadata, digest_list_filename,
					i, HASH_ALGO_SHA256);
		if (ret < 0) {
			write_log("_check_verif_data() returned unexpected result, expected: %d, returned: %d\n",
				  0, ret);
			return -EINVAL;
		}

		ret = unlinkat(self->base_dirfd, "file", 0);
		if (ret == -1) {
			write_log("Failed to unlink %s/file (%s)\n",
				  self->base_dir, strerror(errno));
			return -errno;
		}
	}

	for (i = 0; i < NUM_DIGEST_LISTS_PREFETCH + 1; i++) {
		ret = create_file(self->base_dirfd, "file", NULL);
		if (ret < 0) {
			write_log("Failed to create %s/file linked to NULL (%s)\n",
				  self->base_dir, strerror(-ret));
			return ret;
		}

		ret = snprintf(digest_list_filename,
			       sizeof(digest_list_filename),
			       "%d-tlv-digest_list%d", i, i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		/* Perform the test without the digest list set in the xattr. */
		ret = _check_verif_data(self, _metadata, digest_list_filename,
					i, HASH_ALGO_SHA256);
		if (ret < 0) {
			write_log("_check_verif_data() returned unexpected result, expected: %u, returned: %d\n",
				  0, ret);
			return -EINVAL;
		}

		ret = unlinkat(self->base_dirfd, "file", 0);
		if (ret == -1) {
			write_log("Failed to unlink %s/file (%s)\n",
				  self->base_dir, strerror(errno));
			return -errno;
		}
	}

	return 0;
}

/**
 * verif_data_no_prefetch - Test verification data without prefetching
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function checks the verification data without enabling prefetching
 * of the parent directory of the digest lists.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int verif_data_no_prefetch(struct _test_data_shared_data *self,
				  struct __test_metadata *_metadata)
{
	if (self->no_kprobe)
		SKIP(return 0, "kprobe-based verifiers not available");

	return check_verif_data(self, _metadata);
}

TEST_F_CUSTOM(shared_data, verif_data_no_prefetch)

/**
 * verif_data_prefetch - Test verification data with prefetching
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * This function checks the verification data after enabling prefetching
 * of the parent directory of the digest lists.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int verif_data_prefetch(struct _test_data_shared_data *self,
			       struct __test_metadata *_metadata)
{
	int ret;

	if (self->no_kprobe)
		SKIP(return 0, "kprobe-based verifiers not available");

	ret = lsetxattr(self->digest_lists_dir, XATTR_NAME_DIG_PREFETCH, "1", 1,
			0);
	if (ret == -1) {
		write_log("Failed to set xattr %s to %s (%s)\n",
			  XATTR_NAME_DIG_PREFETCH, self->digest_lists_dir,
			  strerror(errno));
		return -errno;
	}

	return check_verif_data(self, _metadata);
}

TEST_F_CUSTOM(shared_data, verif_data_prefetch)

/**
 * check_digest_list_filenames - Check prefetched/parsed digest list file names
 * @self: Test shared state
 * @_metadata: Test metadata
 * @start_number: Start sequence number of the digest list
 * @num_digest_lists: Number of digest lists to prefetch
 *
 * This function reads the prefetch buffer in the VFS containing the list of
 * prefetched and parsed digest lists, and compares it with the expected list
 * of digest lists, generated from the @start_number and @num_digest_lists
 * parameters.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int check_digest_list_filenames(struct _test_data_shared_data *self,
				       struct __test_metadata *_metadata,
				       unsigned int start_number,
				       unsigned int num_digest_lists)
{
	size_t buf_len = sizeof(self->buffer) / 2;
	char *digest_lists = self->buffer;
	char *digest_lists_debug = self->buffer + buf_len;
	size_t offset = 0;
	unsigned int i;
	ssize_t len;
	int ret;

	memset(digest_lists_debug, 0, buf_len);
	memset(digest_lists, 0, buf_len);

	ret = recv_cmd(self, _metadata, digest_lists_debug, buf_len - 1, &len);
	if (ret < 0)
		return ret;

	for (i = start_number; i < start_number + num_digest_lists; i++) {
		len = snprintf(digest_lists + offset, buf_len - offset,
			       "%s%u-tlv-digest_list%u", offset ? "," : "", i,
			       i);
		if (len < 0 || (size_t)len >= buf_len - offset) {
			write_log("Not enough space to store digest list file names\n");
			return -ENOSPC;
		}

		offset += len;
	}

	if (strcmp(digest_lists, digest_lists_debug) != 0) {
		write_log("Digest list filenames mismatch: expected: %s, debug: %s\n",
			  digest_lists, digest_lists_debug);
		return -EINVAL;
	}

	return 0;
}

/**
 * check_prefetch_list_sync - Check prefetched/parsed digest lists (sync)
 * @self: Test shared state
 * @_metadata: Test metadata
 * @start_number: Start sequence number of the digest list
 * @num_digest_lists: Number of digest lists to prefetch
 *
 * Check the prefetching buffer for the digest lists interval specified with the
 * @start_number and @num_digest_lists parameters. Setup a file linked to the
 * last digest list in the interval, to see if a digest cache is created from it
 * and the previous ones are prefetched. It is the synchronous version, there
 * are no concurrent requests.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int check_prefetch_list_sync(struct _test_data_shared_data *self,
				    struct __test_metadata *_metadata,
				    unsigned int start_number,
				    unsigned int num_digest_lists)
{
	char digest_list_filename[NAME_MAX + 1], filename[NAME_MAX + 1];
	unsigned int last_number = start_number + num_digest_lists - 1;
	int ret;

	ret = snprintf(filename, sizeof(filename), "file%u", last_number);
	if (ret < 0) {
		write_log("Failed to set filename\n");
		return -ENOSPC;
	}

	ret = snprintf(digest_list_filename, sizeof(digest_list_filename),
		       "%u-tlv-digest_list%u", last_number, last_number);
	if (ret < 0) {
		write_log("Failed to set filename\n");
		return -ENOSPC;
	}

	ret = create_file(self->base_dirfd, filename, digest_list_filename);
	if (ret < 0) {
		write_log("Failed to create %s/%s linked to %s (%s)\n",
			  self->base_dir, filename, digest_list_filename,
			  strerror(-ret));
		return ret;
	}

	ret = send_cmd(self, _metadata, "%s|%s/%s",
		       commands_str[DIGEST_CACHE_GET], self->base_dir,
		       filename);
	if (ret < 0) {
		write_log("send_cmd() returned unexpected result, expected: %d, returned: %d\n",
			  0, ret);
		return -EINVAL;
	}

	ret = check_digest_list_filenames(self, _metadata, start_number,
					  num_digest_lists);
	if (ret < 0)
		return ret;

	ret = unlinkat(self->base_dirfd, filename, 0);
	if (ret == -1) {
		write_log("Failed to unlink %s/%s (%s)\n", self->base_dir,
			  filename, strerror(errno));
		return -errno;
	}

	return send_cmd(self, _metadata, "%s", commands_str[DIGEST_CACHE_PUT]);
}

/**
 * digest_cache_async_req - Execute a DIGEST_CACHE_GET_PUT command in a thread
 * @arg: Thread argument
 *
 * Execute a DIGEST_CACHE_GET_PUT command in a thread with the passed argument.
 *
 * Return: NULL on success, an error pointer otherwise.
 */
static void *digest_cache_async_req(void *arg)
{
	struct thread_arg *t_arg = arg;
	char buffer[BUF_SIZE];
	int ret, cmd_len, debugfd;

	usleep(t_arg->delay);

	cmd_len = snprintf(buffer, sizeof(buffer), "%s|%s/file%u",
			   commands_str[DIGEST_CACHE_GET_PUT], t_arg->base_dir,
			   t_arg->suffix);
	if (cmd_len < 0)
		return (void *)(long)-ENOSPC;

	debugfd = open(DIGEST_CACHE_DEBUG_INTERFACE, O_RDWR, 0);
	if (debugfd == -1)
		return (void *)(long)-EIO;

	ret = write(debugfd, buffer, cmd_len);

	close(debugfd);

	if (ret != cmd_len)
		return (void *)(long)-EIO;

	return NULL;
}

/**
 * check_prefetch_list_async - Check prefetched/parsed digest lists (async)
 * @self: Test shared state
 * @_metadata: Test metadata
 * @start_number: Start sequence number of the digest list
 * @num_digest_lists: Number of digest lists to prefetch
 *
 * Check the prefetching buffer for the digest lists interval specified with the
 * @start_number and @num_digest_lists parameters. For each number in the
 * interval, create a file with the number as suffix, and link it to a digest
 * list with the same number as prefix/suffix. Send the number interval to the
 * VFS, so that the latter can do a batch of asynchronous and concurrent get/put
 * requests on the created files. Prefetching should always return the same list
 * of digest list file names, regardless of which get/put request is served
 * first.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int check_prefetch_list_async(struct _test_data_shared_data *self,
				     struct __test_metadata *_metadata,
				     unsigned int start_number,
				     unsigned int num_digest_lists)
{
	char digest_list_filename[NAME_MAX + 1], filename[NAME_MAX + 1];
	pthread_t t[NUM_DIGEST_LISTS_PREFETCH];
	struct thread_arg t_arg[NUM_DIGEST_LISTS_PREFETCH];
	unsigned int i, j, seed = time(NULL);
	void *res;
	int ret = 0;

	for (i = start_number; i < start_number + num_digest_lists; i++) {
		ret = snprintf(filename, sizeof(filename), "file%u",
			       NUM_DIGEST_LISTS_PREFETCH - 1 - i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = snprintf(digest_list_filename,
			       sizeof(digest_list_filename),
			       "%u-tlv-digest_list%u", i, i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = create_file(self->base_dirfd, filename,
				  digest_list_filename);
		if (ret < 0) {
			write_log("Failed to create %s/%s linked to %s (%s)\n",
				  self->base_dir, filename,
				  digest_list_filename, strerror(-ret));
			return ret;
		}
	}

	srand(seed);

	/* Do batch of get/put to test with concurrent requests. */
	for (i = 0; i < NUM_DIGEST_LISTS_PREFETCH; i++) {
		t_arg[i].suffix = i;
		t_arg[i].delay = rand() % 100000;
		t_arg[i].base_dir = self->base_dir;

		ret = pthread_create(&t[i], 0, digest_cache_async_req,
				     &t_arg[i]);
		if (ret != 0)
			break;
	}

	for (j = 0; j < i; j++) {
		pthread_join(t[j], &res);
		if (res && ret == 0)
			ret = -EINVAL;
	}

	if (ret != 0)
		return ret > 0 ? -ret : ret;

	return check_digest_list_filenames(self, _metadata, start_number,
					   num_digest_lists);
}

/**
 * prepare_prefetch - Generate digest lists and setup env for prefetch tests
 * @self: Test shared state
 * @_metadata: Test metadata
 * @start_number: Start sequence number of the digest list
 * @num_digest_lists: Number of digest lists to generate
 *
 * Generate the digest lists and enable prefetching in the parent directory.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int prepare_prefetch(struct _test_data_shared_data *self,
			    struct __test_metadata *_metadata,
			    unsigned int start_number,
			    unsigned int num_digest_lists)
{
	char digest_list_filename[NAME_MAX + 1];
	int ret, i;

	ret = send_cmd(self, _metadata, "%s|%s",
		       commands_str[DIGEST_CACHE_ENABLE_VERIF],
		       verifs_str[VERIF_PREFETCH]);
	if (ret < 0)
		return ret;

	ret = send_cmd(self, _metadata, "%s|%s",
		       commands_str[DIGEST_CACHE_SET_VERIF],
		       verifs_str[VERIF_PREFETCH]);
	if (ret < 0)
		return ret;

	for (i = (int)(start_number + num_digest_lists - 1);
	     i >= (int)start_number; i--) {
		ret = snprintf(digest_list_filename,
			       sizeof(digest_list_filename),
			       "%d-tlv-digest_list%d", i, i);
		if (ret < 0) {
			write_log("Failed to set filename\n");
			return -ENOSPC;
		}

		ret = gen_tlv_list_seq(self->digest_lists_dirfd,
				       digest_list_filename,
				       HASH_ALGO_SHA256,
				       DIGEST_CACHE_TYPE_CONTENT, i, 1,
				       TLV_NO_FAILURE);
		if (ret < 0) {
			write_log("Failed to generate digest list %s/%s (%s)\n",
				  self->digest_lists_dir, digest_list_filename,
				  strerror(-ret));
			return ret;
		}
	}

	ret = fsetxattr(self->digest_lists_dirfd, XATTR_NAME_DIG_PREFETCH, "1",
			1, 0);
	if (ret == -1) {
		write_log("Failed to set xattr %s to %s (%s)\n",
			  XATTR_NAME_DIG_PREFETCH, self->digest_lists_dir,
			  strerror(errno));
		return -errno;
	}

	return 0;
}

/**
 * prefetch_sync - Test prefetch with synchronous requests
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * Test the prefetching functionality with synchronous requests.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int prefetch_sync(struct _test_data_shared_data *self,
			 struct __test_metadata *_metadata)
{
	unsigned int i;
	int ret;

	if (self->no_kprobe)
		SKIP(return 0, "kprobe-based verifiers not available");

	ret = prepare_prefetch(self, _metadata, 0, NUM_DIGEST_LISTS_PREFETCH);
	if (ret < 0)
		return ret;

	for (i = 0; i < NUM_DIGEST_LISTS_PREFETCH; i += PREFETCH_GROUP) {
		ret = check_prefetch_list_sync(self, _metadata, i,
					       PREFETCH_GROUP);
		if (ret < 0)
			return ret;
	}

	return 0;
}

TEST_F_CUSTOM(shared_data, prefetch_sync)

/**
 * prefetch_async - Test prefetch with asynchronous requests
 * @self: Test shared state
 * @_metadata: Test metadata
 *
 * Test the prefetching functionality with asynchronous requests.
 *
 * Return: Zero on success, a negative value otherwise.
 */
static int prefetch_async(struct _test_data_shared_data *self,
			  struct __test_metadata *_metadata)
{
	int ret;

	if (self->no_kprobe)
		SKIP(return 0, "kprobe-based verifiers not available");

	ret = prepare_prefetch(self, _metadata, 0, NUM_DIGEST_LISTS_PREFETCH);
	if (ret < 0)
		return ret;

	return check_prefetch_list_async(self, _metadata, 0,
					 NUM_DIGEST_LISTS_PREFETCH);
}

TEST_F_CUSTOM(shared_data, prefetch_async)

TEST_HARNESS_MAIN
