/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Internal header of the Integrity Digest Cache.
 */

#ifndef _DIGEST_CACHE_INTERNAL_H
#define _DIGEST_CACHE_INTERNAL_H

#include <linux/fsnotify_backend.h>
#include <linux/digest_cache.h>
#include <linux/workqueue.h>

#define HTABLE_LOOKUP_MAX_ATTEMPTS 10

#define DIGEST_CACHE_FILE_MASK	(FS_OPEN | FS_MODIFY | FS_ATTRIB | FS_MOVE_SELF)
#define DIGEST_CACHE_DIR_MASK	(DIGEST_CACHE_FILE_MASK | FS_CREATE | \
				 FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO | \
				 FS_DELETE_SELF | FS_EVENT_ON_CHILD)

/* Digest cache bits in flags. */
#define INIT_IN_PROGRESS	0 /* Digest cache being initialized. */
#define INVALID_KEEP		1 /* Digest cache invalid (keep dig_owner). */
#define INVALID_CLEAR		2 /* Digest cache invalid (clear dig_owner). */
#define IS_DIR			3 /* Digest cache created from dir. */
#define RESET			4 /* Digest cache to be recreated. */

/* Digest cache inode metadata bits in flags. */
#define DIG_PREFETCH_CHECKED	0 /* Checked if prefetching enabled. */
#define DIG_PREFETCH_ENABLED	1 /* Prefetching enabled. */

#define DIG_EV_INFO(x) { x, #x }
#define DIG_EV_INFO_BUF_LEN 128
#define DIG_EV_INFO_NAME_SELF "self"

/**
 * struct digest_cache_result - Digest cache lookup result
 * @list: Entry in the request inode lookup result list
 * @algo: Algorithm of the digest looked up
 * @type: Type of the digest looked up
 * @serial: Serial of the found digest cache
 *
 * This structure contains the serial of the digest cache found by the last
 * successful lookup of a digest with algorithm @algo and type @type for the
 * request inode. Lookups of different digests of the same file can find
 * different digest caches, if the digest lists are taken from a directory,
 * hence there is one lookup result per digest algorithm and type.
 */
struct digest_cache_result {
	struct hlist_node list;
	enum hash_algo algo;
	enum digest_cache_types type;
	u64 serial;
};

/**
 * struct digest_cache_ev_info - Info about an fsnotify event
 * @bit: Event bit
 * @name: Event name
 *
 * This structure contains info about an fsnotify event.
 */
struct digest_cache_ev_info {
	u32 bit;
	const char *name;
};

/**
 * struct digest_cache_entry_dir - Entry of a directory digest cache hash table
 * @hnext: Pointer to the next element in the collision list
 * @cache: File digest cache containing the digest
 *
 * This structure represents an entry of a directory digest cache hash table,
 * storing the file digest cache containing the digest used as index.
 */
struct digest_cache_entry_dir {
	struct hlist_node hnext;
	struct digest_cache *cache;
};

/**
 * struct digest_cache_readdir_cb - Structure to store information for dir iter
 * @ctx: Context structure
 * @digest_cache: Directory digest cache
 * @ret: Last result of directory iterator
 *
 * This structure stores information to be passed from the iterate_dir() caller
 * to the directory iterator.
 */
struct digest_cache_readdir_cb {
	struct dir_context ctx;
	struct digest_cache *digest_cache;
	int ret;
};

/**
 * struct digest_cache_dir_entry - Directory entry
 * @list: Linked list of directory entries
 * @digest_cache: Digest cache associated to the directory entry
 * @cur_entries_added: Current num of dir entry caches added to dir hash table
 * @seq_num: Sequence number of the directory entry from file name
 * @name: File name of the directory entry
 *
 * This structure represents a directory entry with a digest cache created
 * from that entry.
 */
struct digest_cache_dir_entry {
	struct list_head list;
	struct digest_cache *digest_cache;
	unsigned int cur_entries_added;
	unsigned int seq_num;
	char name[];
};

/**
 * struct digest_cache_verif - Verification data of a digest list
 * @list: Linked list
 * @verif_id: Identifier of who verified the digest list
 * @data: Opaque data set by the digest list verifier
 * @data_len: Length of @data
 *
 * This structure contains opaque data containing the result of verification
 * of the digest list by a verifier.
 */
struct digest_cache_verif {
	struct list_head list;
	char *verif_id;
	u8 *data;
	size_t data_len;
};

/**
 * struct digest_cache_read_work - Structure to schedule reading a digest list
 * @work: Work structure
 * @file: File descriptor of the digest list to read
 * @data: Digest list data (updated)
 * @ret: Return value from kernel_read_file() (updated)
 *
 * This structure contains the necessary information to schedule reading a
 * digest list.
 */
struct digest_cache_read_work {
	struct work_struct work;
	struct file *file;
	void *data;
	int ret;
};

/**
 * struct digest_cache_entry - Entry of a digest cache hash table
 * @hnext: Pointer to the next element in the collision list
 * @digest: Stored digest
 *
 * This structure represents an entry of a digest cache hash table, storing a
 * digest.
 */
struct digest_cache_entry {
	struct hlist_node hnext;
	u8 digest[];
};

/**
 * struct digest_cache_htable - Hash table
 * @next: Next hash table in the linked list
 * @slots: Hash table slots
 * @num_slots: Number of slots
 * @num_digests: Number of digests stored in the hash table
 * @algo: Algorithm of the digests
 * @type: Digest type
 *
 * This structure is a hash table storing digests of file data or metadata.
 */
struct digest_cache_htable {
	struct list_head next;
	struct hlist_head *slots;
	u32 num_slots;
	u64 num_digests;
	enum hash_algo algo;
	enum digest_cache_types type;
};

/**
 * struct digest_cache - Digest cache
 * @rcu: RCU head for freeing the digest cache after the grace period
 * @htables: Hash tables (one per algorithm and digest type)
 * @dir_entries: List of files in a directory and the digest cache
 * @dir_slots: Directory digest cache hash table
 * @dir_num_entries: Num of dir entries
 * @dir_entries_added: Num of dir entries whose digests were added to dir htable
 * @ref_count: Number of references to the digest cache
 * @path_str: Path of the digest list the digest cache was created from
 * @serial: Serial number
 * @seq_num: Sequence number for global changes
 * @flags: Control flags
 * @verif_data: Verification data regarding the digest list
 * @lock: Protects verification data and dir digest cache modifications
 *
 * This structure represents a cache of digests extracted from a digest list.
 */
struct digest_cache {
	struct rcu_head rcu;
	struct list_head htables;
	struct list_head dir_entries;
	struct hlist_head *dir_slots;
	unsigned int dir_num_entries;
	atomic_t dir_entries_added;
	refcount_t ref_count;
	char *path_str;
	u64 serial;
	u64 seq_num;
	unsigned long flags;
	struct list_head verif_data;
	spinlock_t lock;
};

/**
 * struct digest_cache_mark - Digest cache pointer in the inode mark
 * @mark: Filesystem mark
 * @dig_owner: Digest cache created from this inode
 * @dig_mutex: Protects the other fields except for @mark
 * @num_requests: Number of in-flight digest lookup requests (num tasks limit)
 * @flags: Inode-specific flags
 * @results: Lookup results for the inode, one per digest algorithm and type
 * @xattr_gen: Generation of the inode xattr, incremented on FS_ATTRIB
 *
 * This structure contains a reference to the created digest cache, protected
 * by a mutex. It also contains inode-specific flags.
 */
struct digest_cache_mark {
	struct fsnotify_mark mark;
	struct digest_cache *dig_owner;
	struct mutex dig_mutex;
	unsigned int num_requests;
	u32 flags;
	struct hlist_head results;
	u64 xattr_gen;
};

extern struct fsnotify_group *digest_cache_group;
extern struct cred *digest_cache_cred;
extern char *digest_cache_def_path_str;
extern atomic64_t digest_cache_seq_num;
extern struct rw_semaphore digest_cache_change_sem;
extern const char * const digest_cache_types_str[DIGEST_CACHE_TYPE__LAST];

/**
 * digest_cache_mark_inode - Get digest cache mark from inode
 * @inode_mark: Inode fsnotify mark
 *
 * This function gets the digest cache mark from the inode fsnotify mark.
 *
 * Return: The digest cache mark.
 */
static inline struct digest_cache_mark *
digest_cache_mark_inode(struct fsnotify_mark *inode_mark)
{
	return container_of(inode_mark, struct digest_cache_mark, mark);
}

/**
 * digest_cache_put_mark - Put digest cache mark
 * @dig_mark: Digest cache fsnotify mark
 *
 * Release a digest cache mark.
 */
static inline void digest_cache_put_mark(struct digest_cache_mark *dig_mark)
{
	fsnotify_put_mark(&dig_mark->mark);
}

/**
 * _digest_cache_ref - Increase the digest cache reference count
 * @digest_cache: Digest cache
 * @caller: Calling function
 * @line: Line in the source file of the function call
 * @not_zero: Increment only if the counter didn't reach zero.
 *
 * This function increases the reference count of the passed digest cache.
 *
 * Return: The passed digest cache, or NULL if @not_zero is true and the
 *	   reference count is zero.
 */
static inline struct digest_cache *
_digest_cache_ref(struct digest_cache *digest_cache, const char *caller,
		  int line, bool not_zero)
{
	if (not_zero) {
		if (!refcount_inc_not_zero(&digest_cache->ref_count))
			return NULL;
	} else {
		refcount_inc(&digest_cache->ref_count);
	}

	pr_debug("Ref (+) digest cache %s:%llu (ref count: %d, [%s:%d])\n",
		 digest_cache->path_str, digest_cache->serial,
		 refcount_read(&digest_cache->ref_count), caller, line);
	return digest_cache;
}

/**
 * _digest_cache_unref - Decrease the digest cache reference count
 * @digest_cache: Digest cache
 * @caller: Calling function
 * @line: Line in the source file of the function call
 *
 * This function decreases the reference count of the passed digest cache.
 *
 * Return: The passed digest cache if ref. count becomes zero, NULL otherwise.
 */
static inline struct digest_cache *
_digest_cache_unref(struct digest_cache *digest_cache, const char *caller,
		    int line)
{
	bool ref_is_zero;

	/* Unreliable ref. count, but cannot decrement before print (UAF). */
	pr_debug("Ref (-) digest cache %s:%llu (ref count: %d [%s:%d])\n",
		 digest_cache->path_str, digest_cache->serial,
		 refcount_read(&digest_cache->ref_count) - 1, caller, line);

	ref_is_zero = refcount_dec_and_test(&digest_cache->ref_count);
	return (ref_is_zero) ? digest_cache : NULL;
}

#define digest_cache_ref(cache) \
	_digest_cache_ref(cache, __func__, __LINE__, false)
#define digest_cache_ref_not_zero(cache) \
	_digest_cache_ref(cache, __func__, __LINE__, true)
#define digest_cache_unref(cache) _digest_cache_unref(cache, __func__, __LINE__)

/* main.c */
struct digest_cache_mark *digest_cache_get_mark(struct inode *inode,
						bool alloc);
struct digest_cache *digest_cache_create(struct file *file_user,
					 struct path *base_path,
					 const char *base_path_str,
					 const char *filename, u64 seq_num);
struct digest_cache *digest_cache_get_from_serial(u64 serial);

/* new.c */
bool digest_cache_prefetch_is_enabled(struct path *digest_list_path,
				      const char *path_str);
void digest_cache_prefetch_disable(struct path *digest_list_path,
				   const char *path_str);
struct digest_cache *digest_cache_new(struct file *file_user);

/* sysfs.c */
int __init digest_cache_sysfs_init(void);

/* htable.c */
void digest_cache_htable_free(struct digest_cache *digest_cache);
int digest_cache_dir_htable_init(struct digest_cache *dir_cache);
int digest_cache_dir_htable_add(struct digest_cache *dir_cache,
				struct digest_cache *file_cache);
struct digest_cache *
digest_cache_dir_htable_lookup(struct file *file_user,
			       struct digest_cache *dir_cache, const u8 *digest,
			       enum hash_algo algo,
			       enum digest_cache_types type);
void digest_cache_dir_htable_free(struct digest_cache *dir_cache);

/* parsers.c */
int digest_cache_parse_digest_list(struct digest_cache *digest_cache,
				   const u8 *data, size_t data_len);

/* populate.c */
struct digest_cache *digest_cache_from_file(struct file *file);
int digest_cache_populate(struct path *digest_list_path,
			  struct digest_cache *digest_cache);

/* modsig.c */
size_t digest_cache_strip_modsig(const u8 *data, size_t data_len);

/* verif.c */
void digest_cache_verif_free(struct digest_cache *digest_cache);

/* dir.c */
int digest_cache_dir_add_entries(struct path *digest_list_path,
				 struct digest_cache *digest_cache);
struct digest_cache *
digest_cache_dir_lookup_digest(struct file *file_user,
			       struct digest_cache *digest_cache,
			       const u8 *digest, enum hash_algo algo,
			       enum digest_cache_types type);
struct digest_cache *
digest_cache_dir_lookup_filename(struct file *file_user, struct path *dir_path,
				 const char *path_str, const char *filename,
				 u64 seq_num);
void digest_cache_dir_free(struct digest_cache *digest_cache);

/* reset.c */
int digest_cache_handle_inode_event(struct fsnotify_mark *mark, u32 mask,
				    struct inode *inode, struct inode *dir,
				    const struct qstr *file_name, u32 cookie);
bool digest_cache_check_reset(struct digest_cache *digest_cache,
			      bool check_path);

/* result.c */
void digest_cache_result_set(struct file *file_user,
			     struct digest_cache_mark *dig_mark, u64 xattr_gen,
			     enum hash_algo algo, enum digest_cache_types type,
			     u64 digest_cache_serial);
struct digest_cache *
digest_cache_result_get(struct file *file_user,
			struct digest_cache_mark *dig_mark, enum hash_algo algo,
			enum digest_cache_types type, bool check_path);
void digest_cache_result_changed(const char *filename,
				 unsigned int filename_len,
				 struct digest_cache_mark *dig_mark);
void digest_cache_result_free(struct digest_cache_mark *dig_mark);

#endif /* _DIGEST_CACHE_INTERNAL_H */
