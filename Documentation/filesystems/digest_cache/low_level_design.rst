.. SPDX-License-Identifier: GPL-2.0 OR MIT

================
Low Level Design
================

VFS and LSM
===========

Before delving into the details of the Integrity Digest Cache low level
design, this section introduces the low level design architecture including
the VFS and LSM infrastructure. It is depicted in the figure below.

::

             +-------------------+  +-------------+
             | LSM infrastructure|  |  Integrity  |  query digest
             |     +------+      |  |    Users    |---------------+
             |     | hook |-------->|    (LSMs)   |               |
             |     +------+      |  +-------------+               |
             +--------^----------+         |                      |
                      |                    |                      |
                      |                    v                      v
             +--------|----------+  +-------------+          +---------+
             |  |     |   VFS    |  |  Integrity  |          |Integrity|
             |  |     |          |  |  Providers  |          |  Digest |
             |  | +-----------+  |  |    (LSMs)   |          |  Cache  |
 open()   -->|V | |  syscall  |  |  +-------------+          +---------+
             |F | | implemen- |  |         |          Add marks   ^
 unlink() -->|S | |   tation  |  |         |          to: file to |
             |  | +-----------+  |         v          verify and  |
 ...      -->|A |       |        |  +-------------+   digest list |
             |P |       |        |  |    Other    |   inodes      |
             |I |       |        |  |     LSMs    |               |
             |  |       |        |  +-------------+               |
             |  |       v        |                                |
             |  | +-----------+  |                                |
             |  | |  fsnotify |<----------------------------------+
             |  | +-----------+  |  Notify events to marked inodes
             |  |                |
             +-------------------+

The VFS serves the requests (syscalls) for file and directory accesses by
the user and system processes, through its API. Each syscall implementation
contains a call to a security hook, defined by the LSM infrastructure.

The purpose of the security hook is to ask the LSMs interested in that hook
to have a say if the operation should be allowed or denied.

Calling the security hook causes the Integrity Users, the Integrity
Providers, and the other LSMs to be invoked (assuming that they are
interested).

If the Integrity Users wish to use the Integrity Digest Cache to query a
digest, the latter attaches an fsnotify mark to the file to verify and
digest list inodes.

Whenever there are operations on the inodes with the mark, fsnotify
notifies the Integrity Digest Cache about them. This is how for example the
Integrity Digest Cache is notified about the unlink of a file.


Software stack
==============

The Integrity Digest Cache high level modules are translated in several low
level units.

::

 +---------------+ +---------------+ +---------------+ +---------------+
 |     Lookup    | |   Management  | | Initialization| |  Verification |
 |     Module    | |     Module    | |     Module    | |     Module    |
 | ------------- | | ------------- | | ------------- | | ------------- |
 |               | |               | |               | |               |
 |      dir      | |      dir      | |  htable (file | |     verif     |
 |    (lookup)   | |   (prefetch)  | |   init/add,   | |               |
 |               | |               | |   dir init)   | |               |
 |  htable (dir  | |      main     | |               | |               |
 |  add/lookup)  | |               | |      dir      | |               |
 |               | |      new      | | (add entries) | |               |
 |     htable    | |               | |               | |               |
 | (file lookup) | |               | |     modsig    | |               |
 |               | |               | |               | |               |
 |               | |               | |    populate   | |               |
 |               | |               | |               | |               |
 |               | |               | |    parsers    | |               |
 +---------------+ +---------------+ +---------------+ +---------------+

 +---------------+ +---------------+ +---------------+
 |   Debugging   | |  Modification | |     Result    |
 |     Module    | |     Module    | |     Module    |
 | ------------- | | ------------- | | ------------- |
 |               | |               | |               |
 |    testmod    | |     reset     | |     result    |
 |  (selftests)  | |               | |               |
 +---------------+ +---------------+ +---------------+

 +---------------------------------------------------------------------+
 | Interface                         +-------+                         |
 |                                   | sysfs |                         |
 |                                   +-------+                         |
 +---------------------------------------------------------------------+

Most of the units are mapped 1:1 to the respective modules, with the
exception of the Digest Cache Management module, the Digest Cache
Initialization module, and Digest Cache Lookup module, which are realized
through multiple units.

The htable unit is used by the Digest Cache Lookup module, for the digest
lookup in the file digest cache, digest add/lookup in the directory digest
cache, and by the Digest Cache Initialization module, for populating a
file digest cache with the digests extracted from the digest lists, and for
initializing the htable in the directory digest cache.

The dir unit is used by the Digest Cache Lookup module, to add and lookup a
digest in the directory digest cache, by the Digest Cache Management
module, to lookup a digest list with the prefetching method, and by the
Digest Cache Initialization module to initialize the directory digest cache
with the directory entries.

At the bottom of the software stack there is the sysfs unit, which
implements the Path API.


Data structures
===============

digest_cache_mark and digest_cache_result
-----------------------------------------

Section :ref:`digest_cache_types_refs` introduced the storage reference
type as a way to bind the digest lists and the digest list directory to a
digest cache. The Integrity Digest Cache implements this reference type by
introducing a new data structure called digest_cache_mark. The new data
structure is dynamically allocated when the reference needs to be
established, and is attached to the list of inode marks.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_mark

The digest_cache_mark has also other purposes. Section
:ref:`digest_cache_init` described the possible ABBA deadlock between two
inodes if the two concurrent Integrity Users attempt to call the Integrity
Digest Cache under their own lock. The Integrity Digest Cache avoids this
situation by introducing the concept of exclusive roles for an inode: an
inode cannot be a file to verify and a digest list at the same time.

The digest_cache_mark assumes the role of file to verify if the
num_requests field is greater than zero. It assumes the role of digest list
if the dig_owner pointer is not NULL. The field update and exclusivity
check are atomically done under dig_mutex.

The flags member is currently used for the prefetching feature:

- *DIG_PREFETCH_CHECKED*: whether or not the trusted.digest_cache.prefetch
  xattr was checked;

- *DIG_PREFETCH_ENABLED*: whether or not prefetching is enabled.

The results member, as mentioned in the structure documentation, contains
a linked list of successful query results. It is described as follows.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_result

Finally, the xattr_gen member is used to check if the
trusted.digest_cache.list xattr changed during the execution of a query, so
that the result is not stored in the results member.


digest_cache and related data structures
----------------------------------------

Structures
~~~~~~~~~~

The digest_cache data structure is the low level representation of the
digest cache. It is an ephemeral dynamically allocated object; after being
created, it exists as long as there are references to it.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache

The defined digest_cache flags are:

- *INIT_IN_PROGRESS*: the digest cache is being initialized;

- *INVALID_KEEP*: the digest cache is incomplete due to an error during
  initialization, and the Integrity Digest Cache will not attempt to create
  it again;

- *INVALID_CLEAR*: the digest cache is incomplete due to an error during
  initialization, but the Integrity Digest Cache will attempt to create
  it again because the error is transient (e.g., out of memory);

- *IS_DIR*: the digest cache is a directory digest cache;

- *RESET*: the digest cache has been reset.


As mentioned in section :ref:`digest_cache_types_refs`, there are two types
of digest caches: file digest caches (IS_DIR flag clear) and directory
digest caches (IS_DIR flag set). A file digest cache is depicted in the
figure below.

::

  +----+------------------------------+------------------------------+
  |    |                              |                              |
  |    v                              v                              v
  |  +---+   +---+   +---+   +---+  +---+   +---+   +---+   +---+  +---+
  |  |   |-->|   |-->|   |-->|   |  |   |-->|   |-->|   |-->|   |  |   |
  |  +---+   +---+   +---+   +---+  +---+   +---+   +---+   +---+  +---+
  |  |   |-->|   |                  |   |-->|   |                  |   |
  |  +---+   +---+   +--------+     +---+   +---+                  +---+
  |  |   |-->|   |-->| digest |     |   |                          |   |
  |  +---+   +---+   +--------+     +---+                          +---+
  |
  |         Hash table                     Hash table               ...
  |         (SHA256/content)               (SHA384/fsverity)
  |
  |             +-------------+   +-------------+   +-------------+
 File digest -->| Verification|-->| Verification|-->| Verification|
 cache          |     data    |   |     data    |   |     data    |
                |(Provider #1)|   |(Provider #2)|   |(Provider #N)|
                +-------------+   +-------------+   +-------------+

It contains a linked list of hash tables (one per hash algorithm and digest
type) (the htables field) and a linked list of verification data (the
verif_data field).

The hash tables are represented with the htable structure, which contains
the following information.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_htable


The digests in the hash table are represented with the digest_cache_entry
structure, which contain the following information.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_entry

Verification data are represented with the digest_cache_verif structure,
which contains the following information.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_verif

A directory digest cache is depicted in the figure below.

::

  +----+
  |    |
  |    v
  |  +---+   +---+   +---+   +---+
  |  |   |-->|   |-->|   |-->|   |
  |  +---+   +---+   +---+   +---+
  |  |   |-->|   |
  |  +---+   +---+   +--------------+
  |  |   |-->|   |-->| dir entry #1 |...
  |  +---+   +---+   +--------------+  :
  |                                    :
  |         Hash table                 :
  |                                    :
  |            +-------------+         v          +---+   +---+   +---+
 Dir digest -->| Dir entry #1|-->  File digest -->|   |-->|   |-->|   |
 cache         |  file name  |     cache          +---+   +---+   +---+
               +-------------+      |             |   |-->|   |
                      |             |             +---+   +--------+
                      |             |             |   |-->| digest |
                      |             |             +---+   +--------+
                      |             |
                      |             |   +-------------+  +-------------+
                      |             |   | Verification|  | Verification|
                      |             +-->|     data    |->|     data    |
                      |                 |(Provider #1)|  |(Provider #2)|
                      |                 +-------------+  +-------------+
                      v
               +-------------+
               | Dir entry #2|-->  File digest
               |  file name  |     cache
               +-------------+
                      |
                      v
               +-------------+
               | Dir entry #N|-->  File digest
               |  file name  |     cache
               +-------------+

It also contains one hash table building the association between the
digests in the file digest caches of the directory entries (keys) and the
file digests caches (values). It is used in the directory fast lookup, to
quickly find a file digest cache and read its verification data, without
iterating on all directory entries.

The hash table entry is described as follows.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_entry_dir

A directory digest cache has also a linked list of directory entries,
represented by the digest_cache_dir_entry structure. The
digest_cache_dir_entry structure contains the following information.

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_dir_entry


Digest cache states
~~~~~~~~~~~~~~~~~~~

Except for the IS_DIR flag, the others flags are used to describe the
digest cache current states. They are depicted in the figure below.

::

                       +--->( Not allocated )<-------+
                       |            |                |
                 Error |            | Request        |
                       |            v                |
                       +-------( Created )           |
                                    |                |
       +-------------+--------------+                |
       | Error       | Read and     | Digest list    |
       |             | parse        | modified       |
       v             v              |                |
  ( Invalid ) ( Initialized )       |                |
    |     |       |     |           |                |
    |     |       |     | Digest    |                |
    |     |       |     | list      |                |
    |     |       |     | modified  v                |
    |     +-------|-----+------>( Reset )            |
    |             |                 |                |
    | Release all |                 | Release all    |
    | references  |                 | references     |
    |             |                 |                |
    |             |                 v                |
    +-------------+--------->( Not in use )          |
                                    |          Free  |
                                    +----------------+


*Not allocated*:
initially, the digest cache is not allocated but is created on demand only
when there is a request by an integrity component.

*Created*:
upon request, a new digest cache is created and associated to the digest
list or directory, with the dig_owner relation. If the digest cache is
created from a directory, the IS_DIR flag is set. At this stage, the digest
cache is empty, and has the INIT_IN_PROGRESS flag set.

*Initialized*:
the digest cache is populated from a digest list (file digest cache) or
from the directory entries (directory digest cache). Then, the
INIT_IN_PROGRESS flag is cleared and waiters are notified.

*Invalid*:
if an error occurs during digest cache initialization, the digest cache
enters the invalid state, which prevents the digest cache from being used
for digest lookup. The INVALID_KEEP flag is set if the error is not
transient, which prevents the digest cache from being recreated in the next
query, or the INVALID_CLEAR flag is set if the error is transient, and
creating the digest cache should be attempted again.

*Reset*:
if there is a modification of the underlying digest list or directory, or
the default path changed at any time after creation, or the digest cache is
found detached from its path upon request, or a function to reset all
digest caches was called, the digest cache enters the reset state (the
RESET flag is set). Like for the invalid state, the digest cache is not
suitable for digest lookup.

*Not in use*:
finally, the digest cache becomes not in use when all their references have
been released by the requestors, and then it is freed.


digest_list_parser
------------------

The parser structure contains the information for parsing a particular
digest list format.

.. kernel-doc:: include/linux/digest_cache.h
		:identifiers: digest_list_parser


digest_cache_readdir_cb
-----------------------

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_readdir_cb


digest_cache_read_work
----------------------

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_read_work


digest_cache_ev_info
--------------------

.. kernel-doc:: fs/digest_cache/internal.h
		:identifiers: digest_cache_ev_info


File
----

Section :ref:`digest_cache_init` introduced also the challenge (other than
the ABBA deadlock), of avoiding the Integrity Digest Cache to recurse into
itself.

In order to achieve this goal, the Integrity Digest Cache creates its own
kernel credentials ``digest_cache_cred`` (with all capabilities dropped),
and attaches them to the file descriptors it opens. When it is invoked, it
checks if the credentials of the passed file descriptors match
``digest_cache_cred`` and in that case it refuses to query a digest.


.. _digest_cache_locking:

Locking
=======

The Integrity Digest Cache introduces six locks:

- *dig_mutex* (struct digest_cache_mark): protects the digest_cache_mark
  fields, such as the check and assignment of dig_owner;

- *lock* (struct digest_cache): protects digest_cache structure
  modifications: concurrent operations on verification data; concurrent
  addition of digests in the directory digest cache (regular file digest
  caches are fully populated before they can be obtained by requestors);

- *digest_cache_change_sem* (global): mutually excludes global structure
  changes (for which a global sequence number is incremented) and reading
  those global structures;

- *parsers_rwlock* (global): protect registration/deregistration of new
  parsers, and usage of the parsers for parsing digest lists;

- *request_mutex* (Debugging module, global): serializes the debug
  commands and the read of the verifier output (except for the
  DIGEST_CACHE_GET_PUT command, to test concurrent get/put);

- *prefetch_lock* (Debugging module, global): protects the buffer where
  the prefetch Testing Integrity Provider stores the names of the digest
  lists read.


Workflow
========

Digest Cache Management module units
------------------------------------

Acquire digest cache reference
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The Digest Cache Management module is responsible to fulfill the requests
by the other modules to obtain a digest cache. The Digest Cache Lookup
module passes a file to verify file descriptor, the Digest Cache
Modification module passes the digest list or directory inode, and the
Digest Cache Verification and Result modules pass the digest cache serial.


Digest cache by file to verify file descriptor
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A digest cache can be acquired from the file to verify file descriptor by
calling digest_cache_get(). digest_cache_get() calls digest_cache_new(),
which, together with digest_cache_create(), searches the digest list to
retrieve a suitable digest cache from, using one of the three digest list
lookup methods discussed in :ref:`digest_cache_lookup_models`.

::

 File name lookup

 Other directory/          Digest list directory/
 `-- File to verify        |-- Digest list #1
     (list xattr:          |
     digest list #2) .....>|-- Digest list #2 - -> File digest cache
                           `-- Digest list #N


 File name lookup with prefetching

 Other directory/      +.> Digest list directory/ - -> Dir digest cache
 `-- File to verify ...+   (prefetch xattr: 1)
     (list xattr:          |
     digest list #2)       |-- Digest list #1 - -> File digest cache
                           |   (1. file name mismatch)
                           |-- Digest list #2 - -> File digest cache
                           |   (2. file name match)
                           `-- Digest list #N


 Directory lookup

 Other directory/      +.> Digest list directory/ - -> Dir digest cache
 `-- File to verify ...+   |-- Digest list #1
                           |-- Digest list #2
                           `-- Digest list #N


  - ->  Digest cache reference (dig_owner)
  ...>  VFS lookup

  list xattr: trusted.digest_cache.list
  prefetch xattr: trusted.digest_cache.prefetch

The steps executed for each digest list lookup method are:

- *File name lookup*: digest_cache_new() does a VFS lookup of the default
  path, and digest_cache_create() of the digest list in it if the default
  path is a directory, by using the digest list file name in the file to
  verify trusted.digest_cache.list xattr as base name; it is a relatively
  fast lookup method since which digest list to use in the directory is
  known;

- *File name lookup with prefetching*: if prefetching is enabled in the
  digest list directory (trusted.digest_cache.prefetch is equal to 1),
  digest_cache_new() calls digest_cache_dir_lookup_filename() to find a
  directory entry matching the digest list file name in the
  trusted.digest_cache.list xattr of file to verify; this lookup operation
  can add some latency, especially if the desired digest list is not found
  immediately;

- *Directory lookup*; if file to verify has no trusted.digest_cache.list
  xattr with the digest list file name, digest_cache_new() takes the digest
  cache associated to the directory; in this case the digest lookup will be
  slow because the code has to iterate in every directory entry to search
  the digest.

The figure below shows the digest_cache_new() steps for the file and
directory lookup without prefetching.

::

 File to verify inode                                +--------------+
 (trusted.digest_cache.list xattr:                   |    System    |
  digest list file name, or none)                    |Administrator |
       |                 ^                           +--------------+
       |                 | Digest cache                     |
       |                 |                                  v
 +-----|-----------------|--------+    +--------------------v---------+
 | new v                 |        |    | sysfs                        |
 |  +--------------------------+  |    |                              |
 |  | digest_cache_new         |<------|  Default digest list path    |
 |  | 1. VFS lookup of         |  |    |                              |
 |  |    default path          |  |    +------------------------------+
 |  +--------------------------+  |
 |       |                 ^      |
 +-------|-----------------|------+
         |                 |
         | Digest list or  |           6. return dig_owner
         | directory path  +---------------------------------------+
         |                                                         |
         v                                                         |
 +-----------------------------------------------------------------|--+
 | main                                                            |  |
 |  +---------------------+                                        |  |
 |  | digest_cache_create |  2. VFS lookup of digest list          |  |
 |  +---------------------+                                        |  |
 |       |                                                         |  |
 |       v                                                         |  |
 |  Digest list or directory inode                                 |  |
 |       |                                                         |  |
 |       v                                                         |  |
 |  digest_cache_mark  3. check roles, drop stale dig_owner        |  |
 |  |-- dig_owner <--------------------------------------+         |  |
 |  |-- dig_mutex      4B. alloc dig_owner if not set    |         |  |
 |  `-- ...                                              |         |  |
 |     |    |                      +-------------------------+     |  |
 |     |    +--------------------->| digest_cache_alloc_init |     |  |
 |     |                           +-------------------------+     |  |
 |     | 4A. get dig_owner if set                                  |  |
 |     v                                                           |  |
 |  +------------------------------+                               |  |
 |  | digest_cache_init_wait_check |-------------------------------+  |
 |  +------------------------------+                                  |
 |    5. init/wait for init of dig_owner                              |
 +--------------------------------------------------------------------+

Initially, digest_cache_new() performs a VFS lookup of the current default
path. The default path can be changed by the System Administrator. If
prefetching is not enabled, digest_cache_new() calls digest_cache_create()
directly.

digest_cache_create() finds the digest list or directory to use by calling
digest_cache_get_path(). Then, it performs a role check (file to verify or
digest list) as described in :ref:`digest_cache_init`, with the
num_requests and dig_owner digest cache mark fields. Afterwards, it
searches a digest cache reference in the dig_owner field of the digest list
or directory digest_cache_mark structure.

If digest_cache_create() finds it, it calls digest_cache_init_wait_check()
to wait for the digest cache initialization (clearing of the
INIT_IN_PROGRESS flag). Otherwise, it calls digest_cache_alloc_init() to
allocate a new digest cache and to set it in dig_owner of the digest list
or directory inode. In this case, it is the job of
digest_cache_init_wait_check() to clear the INIT_IN_PROGRESS flag at the
end of the digest cache initialization. Finally the digest cache is
returned to digest_cache_new() with the reference count incremented.

In the case of prefetching, the digest list lookup is slightly different,
as depicted in the figure below.

::

                                                   +--------------+
                                                   |    System    |
                                                   |Administrator |
                                                   +--------------+
                                                          |
                                                          v
 +-----------------------------------------+   +-----------------------+
 | new                                     |   | sysfs                 |
 |  +----------------------------+         |<--|  Default digest       |
 |  | digest_cache_new           |---+     |   |  list path            |
 |  | 1. check prefetch enabled  |<-----+  |   |                       |
 |  +----------------------------+   |  |  |   +-----------------------+
 |       |                           |  |  |
 |       v                           |  |  |
 |  default path inode               |  |  |
 |  |-- prefetch xattr:              |  |  |
 |  |   0 disabled, 1 enabled,       |  |  |
 |  |   or none                      |  |  |
 |  `-- digest_cache_mark            |  |  |
 |      |-- dig_owner                |  |  |
 |      |-- dig_mutex                |  |  |
 |      |-- flags                    |  |  |
 |      `-- ...                      |  |  |
 |                                   |  |  |
 +-----------------------------------|--|--+
                                     |  |
    default path inode,              |  | 5. return dir entry
    list xattr (or none)             |  |    digest cache
                                     |  |    (file name match)
 +-----------------------------------|--|--+  +------------------------+
 | dir                               v  |  |  | main                   |
 |  +------------------------------------+ |  |                        |
 |  | digest_cache_dir_lookup_filename   | |  | 3. Create digest cache |
 |  | 2. lookup of digest list file name | |  |    (file name mismatch)|
 |  |    in directory digest cache       | |  | 4. Create digest cache |
 |  +------------------------------------+ |  |    (file name match)   |
 |       |                                 |  |                        |
 |       v            Directory inode,     |  |                        |
 |  Dir digest cache  dir entry file name  |  | +--------------------+ |
 |  |-- Dir entry #1 -------------------------->|digest_cache_create | |
 |  |                <--------------------------|                    | |
 |  |-- Dir entry #2   File digest cache   |  | +--------------------+ |
 |  `-- Dir entry #N                       |  |      |                 |
 +-----------------------------------------+  |      v                 |
                                              | digest_cache_mark      |
                                              | |-- dig_owner          |
                                              | |-- dig_mutex          |
                                              | `-- ...                |
                                              +------------------------+

First, digest_cache_new() calls digest_cache_dir_lookup_filename() to find
a directory entry matching the digest list file name in the
trusted.digest_cache.list xattr of file to verify.

digest_cache_dir_lookup_filename() calls digest_cache_create() to obtain a
directory digest cache for the default path, iterates over each directory
entry and creates a digest cache for each until there is a match with the
xattr. Finally, it returns the digest cache of the matching directory entry
to digest_cache_new().


Digest cache by digest list or directory inode
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The digest cache retrieval method by digest list or directory inode is
depicted in the figure below.

::

                      +----------------------------+
                      | main                       |
  Digest list or      |                            |
  directory inode     |                            |
 ------------------------> digest_cache_mark       |
                      |    |-- dig_owner ---+      |
                      |    |-- dig_mutex    |      |
                      |    `-- ...          |      |
                      |                     |      |
 <------------------------------------------+      |
  Digest cache        |                            |
                      +----------------------------+

The digest cache, if found, is taken from the dig_owner field of the
digest_cache_mark structure.


Digest cache by serial
^^^^^^^^^^^^^^^^^^^^^^

As already mentioned in :ref:`digest_cache_types_refs`, the Integrity
Digest cache maintains the association between digest cache serial and the
digest cache itself with a serial mapping table.

digest_cache_get_from_serial() returns a temporary reference if the digest
cache exists in the serial mapping table and its reference count didn't go
to zero.


Release digest cache reference
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In order to release a digest cache reference, it is sufficient to call
digest_cache_put(), whose workflow is depicted in the figure below.

::

 Digest list inode
 `-- digest_cache_mark
   | |-- dig_owner ---> Digest cache
   | |-- dig_mutex      (storage reference)
   | `-- ...                         +---------------------------------+
   |                                 | main                            |
   | Inode eviction                  |  +--------------------+         |
   v                             +----->|  digest_cache_put  |         |
 +-----+                         |   |  +--------------------+         |
 | VFS |-------------------------+   |    |                            |
 +-----+                         |   |    | 1. Decrease ref. count     |
                    Digest cache |   |    v                            |
                                 |   |  Digest cache                   |
                                 |   |  |-- ref_count                  |
                                 |   |  `-- ...                        |
  +---------------------------+  |   |    | 2. Free digest cache       |
  |        verif/result       |--+   |    |    (if ref. count == 0)    |
  +---------------------------+      |    v                            |
                 Digest cache        |  +--------------------+         |
               (temporary reference) |  | digest_cache_free  |         |
                                     |  +--------------------+         |
                                     |                                 |
                                     +---------------------------------+

digest_cache_put() can be called internally by the VFS to release a storage
reference at the time the inode is evicted from memory (which causes the
digest_cache_mark structure attached to it to be freed too). Or can also be
called by the verif or result units to release a temporary reference.

digest_cache_put() decreases the digest cache reference count and if it
became zero, it calls digest_cache_free() to free the digest cache.


Changing the default path
~~~~~~~~~~~~~~~~~~~~~~~~~

The previously described digest list lookup methods take the current
default digest list location as a base path (if it is a directory) or as
the final path (if it is a file) for determining the digest list location.

The current digest list location is set at build-time and can be changed by
the System Administrator at run-time. The System Administrator provides the
new digest list location through the Path API, implemented by the sysfs
unit.

Digest caches created from a different digest list location can be
recognized with a sequence number added to the digest cache at creation
time.

Its value is taken from the current value of a global sequence number
maintained by the main unit and increased every time the System
Administrator changes the default digest list location.

Then, recognizing if a digest cache was created from the current default
digest list location can be done as depicted in the figure below.

::

 global seq_num: 0                          |  Default directory change
                                            |  =======================>
                                            |  global seq_num: 1
 Digest list directory #1/                  |
 |-- Digest list #1                         |  Digest list directory #2/
 |-- Digest list #2 - -> File digest cache  |  `-- Digest list #1
 |                      (seq_num: 0)        |
 `-- Digest list #N         ^    ^          |
                            :    :          |
                            :    :          |
     + - - - - - - - - - - -+    + - - - - -|- - - - - - - - +
     :                                      |                :
 Valid digest cache reference               |  Invalid digest cache
 seq_num: 0 == global seq_num: 0            |  reference
                                            |  seq_num: 0 != global
                                            |  seq_num: 1

Since initially the global sequence counter is zero, a created digest cache
for digest list #2 also gets zero as sequence counter. When the default
directory changes, the global sequence counter is increased to one.

Thus, when the digest cache sequence number is compared with the global
sequence number, it becomes clear that the digest cache was not created
from the current path since the sequence numbers don’t match.

This mechanism will be used to mark a digest cache as reset, and force the
Integrity User to get a new digest cache based on the new digest list
location. The same mechanism will be used to mark all the created digest
caches as reset, to rebuild them after a LSM policy update.


Digest Cache Initialization module units
----------------------------------------

The workflow depends on whether the digest cache to initialize is a file
digest cache or a directory digest cache. In both cases, the presented
workflows are executed when the digest cache has the INIT_IN_PROGRESS flag
set.

The flag is cleared when the workflows are completed, and this allows the
waiters that called digest_cache_init_wait_check() to obtain a reference of
the finalized digest cache.


File digest cache initialization
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The workflow for initializing a file digest cache is depicted in the figure
below.

::

 +---------------------------------------+
 | main                                  |
 | +-----------------------------------+ |
 | |    digest_cache_init_wait_check   | |
 | +----------------------------------^+ |
 +-----------|------------------------|--+
             | File digest cache,     |
             | digest list path       | 8. Return digest cache
             |                        |    (file digest cache)
             |                        |
             |                        |
 +-----------|------------------------|--+      +-----------+
 | populate  v                        |  |      | Integrity |
 | +----------------------------+     |  |      | Providers |
 | | digest_cache_populate      |     |  |      +-----------+
 | | 1. Request digest list     |     |  |         ^
 | |    populate                |     |  |         | 4. Notify read
 | +----------------------------+     |  |         | (kernel_read_file)
 |           | 2. Index digest cache  |  |         |
 |           v    by file descriptor  |  |      +-----------+
 |  Digest list file descriptor ------|-------->|    VFS    |
 |           |                        |  |      +-----------+
 |           | 3. Read digest         |  |
 |           |    list (work)         |  |
 |           | 5. Unindex digest      |  |      +-----------+
 |           |    cache               |  |      | modsig    |
 |           |------------------------|-------->|           |
 |           |<-----------------------|---------|           |
 +-----------|------------------------|--+      |           |
             |                        |         +-----------+
             | File digest cache,     |           6. Strip modsig
             | digest list data       |
             |                        |
 +-----------|------------------------|--+
 | parsers   v 7. Parse digest list   |  |
 | +--------------------------------+ |  |
 | | digest_cache_parse_digest_list |-+  |
 | +--------------------------------+    |
 +---------------------------------------+

digest_cache_populate() first calls kernel_file_open() to open the looked
up digest list and obtain a file descriptor. Then, a digest cache is mapped
to the obtained file descriptor, so that Integrity Providers can pass the
latter to set their verification data.

digest_cache_populate() then reads the digest list, unmaps the digest
cache, strips the module appended signature if found, and calls
digest_cache_parse_digest_list() to add the digests to the new file digest
cache.

The behavior of digest_cache_parse_digest_list() is illustrated in the
figure below.

::

 Digest list
 (file digest cache, digest list data)
         |
         | 1. Parse digest list
         v
 +---------------------------------------------------------+
 | parsers                                                 |
 |  +--------------------------------+   +-------------+   | +--------+
 |  | digest_cache_parse_digest_list |-->| load_parser |--->>| Parser |
 |  +--------------------------------+   +-------------+   | | module |
 |               |          3. Load parser module          | +--------+
 |               |             (if not found and           |     |
 |               |             CAP_SYS_MODULE)             |     |
 |               | 2. Lookup parser                        |     |
 |               | 5. Retry lookup                         |     |
 |               v                                         |     |
 |  +--+   +-----------+   +-----------+   +-----------+   |     |
 |  |  |-->|Digest list|-->|Digest list|-->|Digest list|<<-------+
 |  |  |   | parser #1 |   | parser #2 |   | parser #N |   | 4. Register
 |  +--+   +-----------+   +-----------+   +-----------+   |    parser
 |                               |                         |
 |                               | Parser match            |
 +-------------------------------|-------------------------+
                                 | File digest cache,
                                 | digest/algo/type
                                 v
 +---------------------------------------------------------+
 | htable                                                  |
 |               6. Init hash table and add digest         |
 |               +------------------------------+          |
 |               | digest_cache_htable_init/add |          |
 |               +------------------------------+          |
 +---------------------------------------------------------+

As anticipated in section :ref:`digest_list_convention`, the digest list
format is embedded in the digest list file name.
digest_cache_parse_digest_list() looks up the appropriate parser from the
digest list format.

If no registered parser matches the digest list format, and the current
process has the CAP_SYS_MODULE capability, digest_cache_parse_digest_list()
calls load_parser() to load the kernel module with the same name as the
format from /lib/modules/<kernel release>/kernel/fs/digest_cache/parsers.

The kernel module registers the parser at initialization time, and
digest_cache_parse_digest_list() retries the lookup once. If the process
does not have CAP_SYS_MODULE, the digest cache creation fails with the
transient error -EAGAIN, so that it can be attempted again by a process
with enough privileges.

If a suitable parser is found, it extracts the digests from the digest
list, calls digest_cache_htable_init() to initialize a hash table for each
digest algorithm and type, and adds the digests by calling
digest_cache_htable_add().


Directory digest cache initialization
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The workflow for initializing a directory digest cache is depicted in the
figure below.

::

 +-------------------------------------------------+
 | main                                            |
 | +---------------------------------------------+ |
 | |         digest_cache_init_wait_check        | |
 | +-------------------------------------------^-+ |
 +-----------|---------------------------------|---+
             | Dir digest cache,               |
             | directory path                  | 4. Return dir
             |                                 |    digest cache
             | 1. Request                      |
             | digest_cache_dir_add_entries    |
 +-----------|---------------------------------|---+  Directory file
 | dir       v                                 |   |  descriptor
 | +---------------------------------------------+ |   +--------------+
 | |         digest_cache_dir_add_entries        |---->| VFS readdir  |
 | +---------------------------------------------+ |   +--------------+
 |                                                 |  2. Read dir   |
 |                                                 |     entries    |
 |                                                 |                |
 |  Dir digest cache  <---------------------------------------------+
 |  |-- Dir entry #1     3. Add dir entries to     |
 |  |-- Dir entry #2        dir digest cache       |
 |  `-- Dir entry #N                               |
 |                                                 |
 +-------------------------------------------------+

digest_cache_init_wait_check() calls digest_cache_dir_add_entries() to
populate a new directory digest cache. The latter calls the VFS readdir()
function to obtain the directory entries and add their name as a linked
list in the directory digest cache.


Registering and deregistering external parsers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Section :ref:`digest_list_format` mentioned that the Integrity Digest Cache
may provide built-in support for the tlv format. The Integrity Digest Cache
also allows external parsers to be registered/deregistered, to maximize its
compatibility in many scenarios.

A kernel module containing a parser, loaded by load_parser() or manually
(e.g. with modprobe), registers the parser at initialization time and
deregisters it when the kernel module is removed, as depicted in the
figure below.

::

 1A. Register new parser
                        +---------------------------------------------+
                        |                   parsers                   |
  Digest list           |                                             |
  parser #N             |  +---------------------------------------+  |
 ------------------------>>|     digest_cache_register_parser      |  |
                        |  +---------------------------------------+  |
                        |                           |                 |
                        |                           |                 |
                        |                           v                 |
                        |  +-+    +-----+    +-------------+          |
                        |  | |--->| tlv |--->| Digest list |          |
                        |  | |    |     |    |  parser #N  |<-----+   |
                        |  +-+    +-----+    +-------------+      |   |
                        |                                         |   |
                        |                                         |   |
  Digest list           |                                         |   |
  parser #N             |  +-----------------------------------+  |   |
 ------------------------>>|  digest_cache_unregister_parser   |--+   |
                        |  +-----------------------------------+      |
 1B. Unregister parser  +---------------------------------------------+


As mentioned in section :ref:`digest_cache_locking`, registration,
deregistration and usage of the parsers is protected by the parsers_rwlock.
The built-in parsers cannot be deregistered.


Digest Cache Lookup module unit
-------------------------------

Querying a digest and obtaining a file digest cache
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

After being populated, the digest caches can be used for digest lookup. The
workflow is illustrated in the figure below.

::

 +-----------------------------+
 |       Integrity User        |
 +-----------------------------+
    ^                       |  File to verify file descriptor,
    ^                       |  trusted.digest_cache.list (xattr):
    | Digest cache serial   |  digest list file name (or none),
    |                       |  Digest/algo/type
    | 6. Return digest      |
    |    cache serial       |  1. Request lookup digest
    |                       |
 +--|-----------------------|---+           +--------------------------+
 |  |         htable        |   |           |          result          |
 |  |                       |   |           |                          |
 |  |                       v   |           | 2. Get digest cache from |
 |  |                       v   | Digest    |    previous result       |
 | +--------------------------+ | algo/type |  +--------------------+  |
 | |digest_cache_lookup_digest|--------------->|digest_cache_result_|  |
 | |                          |<---------------|        get         |  |
 | +--------------------------+ | Digest    |  +--------------------+  |
 |              |               | cache     |        |        ^        |
 |              | Digest cache  |           +--------|--------|--------+
 |              |               |                    |        |
 | 4. Lookup digest             |           +--------|--------|--------+
 |              |               |           |        |  main  |        |
 |              v               |           |        |        |        |
 | +--------------------------+ |           | Digest |        | Digest |
 | |digest_cache_htable_lookup| |           | cache  |        | cache  |
 | |          (file)          | |           | serial |        |        |
 | +--------------------------+ |           |        |        |        |
 |              |               |           |        |        |        |
 |              |               |           |        v        |        |
 |              |               |           |  +--------------------+  |
 | 5. Release   |               |           |  | digest_cache_get_  |  |
 |    digest    |               |           |  |    from_serial     |  |
 |    cache     |               |           |  +--------------------+  |
 |              |               |           | 3. Resolve digest cache  |
 |              |               |           |    from serial           |
 |              |               | Digest    |                          |
 |              |               | cache     |  +--------------------+  |
 |              +----------------------------->|  digest_cache_put  |  |
 |                              |           |  +--------------------+  |
 +------------------------------+           +--------------------------+

When an Integrity User calls digest_cache_lookup_digest() to do a digest
lookup, the function first calls digest_cache_result_get() to get the
digest cache to lookup from a previous lookup with a matching digest
algorithm and type.

If digest_cache_result_get() finds a matching result, it calls
digest_cache_get_from_serial() to get a temporary digest cache reference
from the digest cache serial, and uses that to lookup the digest in the
digest cache hash tables with digest_cache_htable_lookup().

If the digest cache contains the digest, digest_cache_lookup_digest()
releases the temporary digest cache reference, and returns the digest cache
serial to the caller.

If digest_cache_result_get() does not find a matching result, the workflow
is as follows.

::

 +-------------------------------+
 |            htable             |
 |                               |
 | +---------------------------+ |
 | |digest_cache_lookup_digest | |
 | +---------------------------+ |
 |   |                           | trusted.       +--------------------+
 |   | 1. Sample trusted.        | digest_cache.  |        main        |
 |   |    digest_cache.list      | list (xattr):  |                    |
 |   |    xattr generation       | digest list    | 2. Obtain digest   |
 |   v                           | file name      |    cache           |
 | +---------------------------+ | (or none)      | +----------------+ |
 | |_digest_cache_lookup_digest|------------------->|digest_cache_get| |
 | |                           |<-------------------|                | |
 | +---------------------------+ | Digest         | +----------------+ |
 |      |                        | cache          |                    |
 |      | Digest cache,          |                |                    |
 |      | Digest/algo/type       |                |                    |
 |      v                        |                |                    |
 | +---------------------------+ |                |                    |
 | | digest_cache_dir_lookup_  | |                |                    |
 | |       digest (dir)        | |                |                    |
 | |digest_cache_htable_lookup | |                |                    |
 | |          (file)           | |                |                    |
 | +---------------------------+ |                |                    |
 | 3. Lookup    |                |                | 4. Release         |
 |    digest    |                | Digest         |    digest cache    |
 |              |                | cache          | +----------------+ |
 |              +---------------------------------->|digest_cache_put| |
 |              |                |                | +----------------+ |
 |              | 5. Repeat      | Found digest   +--------------------+
 |              |    lookup if   | cache serial,
 |              |    digest      | trusted.
 |              |    cache       | digest_cache.
 |              |    reset/path  | list xattr     +--------------------+
 |              |    changed     | generation,    |       result       |
 |              |                | Digest         |                    |
 |              |                | algo/type      | +----------------+ |
 |              +---------------------------------->| digest_cache_  | |
 |                               |                | |   result_set   | |
 |                               |                | +----------------+ |
 |                               |                | 6. Store result    |
 |                               |                |    if xattr gen    |
 |                               |                |    not changed     |
 +-------------------------------+                +--------------------+

digest_cache_lookup_digest() first samples the trusted.digest_cache.list
generation to detect changes while the query is performed (if there is a
change, the result is not cached).

Then, digest_cache_lookup_digest() calls _digest_cache_lookup_digest(),
which acquires a reference of the digest cache to lookup by calling
digest_cache_get(), performs the lookup either with
digest_cache_dir_lookup_digest() for directory digest caches, or with
digest_cache_htable_lookup() for file digest caches. After the lookup,
it releases the acquired digest cache reference by calling
digest_cache_put().

_digest_cache_lookup_digest() repeats the lookup if a digest cache was
reset or the directory digest cache changed since it was retrieved.

Finally, if _digest_cache_lookup_digest() returns a positive digest cache
serial, digest_cache_lookup_digest() calls digest_cache_result_set() to
store the result, so that the lookup is faster the next time.

The workflow of digest_cache_dir_lookup_digest(), to search a digest in a
directory digest cache is the following.

::

    ^                 |
    ^ Found file      |  Dir digest cache,
    | digest cache    |  Digest/algo/type
    |                 |
    |                 |
 +--|-----------------|--+                   +-------------------------+
 |  |       dir       |  |                   |         htable          |
 |  |                 |  |                   |                         |
 |  |  1. Lookup      v  | Dir digest cache, |                         |
 |  |     digest      v  | Digest/algo/type  |                         |
 | +-------------------+ |                   |  +-------------------+  |
 | | digest_cache_dir_ |----------------------->| digest_cache_dir_ |  |
 | |   lookup_digest   |<-----------------------|   htable_lookup   |  |
 | +-------------------+ | Found file        |  +-------------------+  |
 |                       | digest cache      |     ^             |     |
 | 3A. Return found      |                   |     |  File       |     |
 |     digest cache      |                   |     |  digest     |     |
 |                       |                   |     |  cache,     |     |
 | 3B. Slow digest       |                   |     |  Digest/    |     |
 |     lookup if not     |                   |     |  algo/type  |     |
 |     all dir entries   |                   |     |             v     |
 |     indexed           |                   |  +-------------------+  |
 |                       |                   |  |   digest_cache_   |  |
 +-----------------------+                   |  |   htable_lookup   |  |
                                             |  +-------------------+  |
                                             |  2. Lookup digest in    |
                                             |     all candidate       |
                                             |     digest caches       |
                                             +-------------------------+

First, digest_cache_dir_lookup_digest() attempts to search the digest in
the directory digest cache itself, by calling
digest_cache_dir_htable_lookup(). The directory digest cache contains a
hash table indexing the file digest caches by the first 2 bytes of the
digests they contain.

Since multiple file digest caches might be found for a given key,
digest_cache_dir_htable_lookup() calls digest_cache_htable_lookup(), to
search the digest in them. If the digest is found in the digest cache, the
workflow terminates, otherwise digest_cache_dir_lookup_digest() proceeds
with the slow path, if not all the directory entries were indexed.

Digests from the directory entries hash tables are added to the directory
digest cache hash table concurrently with the lookup. So, if the digest is
not found in the directory digest cache hash table, it is necessary to
determine which remaining directory entries digest caches need to be
searched.

This is accomplished by storing the number of indexed directory entries in
the directory digest cache, by incrementing it whenever a directory entry
is indexed, and by copying the resulting number in the directory entry
itself.

By sampling the number of indexed directory entries in the digest cache
before the fast lookup, the directory entries to search are the ones not
indexed yet, and the ones whose number is greater than the sampled one
(they were indexed during or after the fast lookup).

The slow lookup is depicted in the figure below.

::

    ^                 |
    ^                 |
    | File digest     |  Dir digest cache,
    | cache           |  Digest/algo/type
    |                 |
    |                 |
    |                 |
 +--|-----------------|--+                    +------------------------+
 |  |       dir       |  |                    |         htable         |
 |  |                 |  |  File digest       |                        |
 |  | 1. Start lookup v  |  cache,            | 8. Lookup digest in    |
 |  |    digest       v  |  Digest/algo/type  |    each dir entry      |
 | +-------------------+ |                    | +--------------------+ |
 | | digest_cache_dir_ |----------------------->|digest_cache_htable_| |
 | |   lookup_digest   |<-----------------------|       lookup       | |
 | +-------------------+ |                    | +--------------------+ |
 |      |                |  File digest       |                        |
 |      |                |  cache             | 9. Return digest       |
 |      | 2. Lookup      |                    |    cache if digest     |
 |      |    digest in   |                    |    found               |
 |      |    dir entries |                    |                        |
 |      |                |                    |                        |
 |      |                |       File digest  |                        |
 |      v                |       cache        | +--------------------+ |
 | Dir digest cache      |                    | | digest_cache_dir_  | |
 | |-- Dir entry #1 ----------+---------------->|     htable_add     | |
 | |                <------+  |               | +--------------------+ |
 | |-- Dir entry #2      | |  |               |                        |
 | `-- Dir entry #N      | |  |               | 6. Index file digest   |
 |                       | |  |               |    cache digests in    |
 |                       | |  |               |    the dir htable      |
 | 5. Pin digest cache   | |  |               |    (if step 5)         |
 |    (if not pinned)    | |  |               |                        |
 |                       | |  |               +------------------------+
 | 7. Increase num       | |  |
 |    indexed dir        | |  |               +------------------------+
 |    entries and        | |  |               |          main          |
 |    store in dir       | |  |               |                        |
 |    entry (if step 5)  | |  |               | 3. Create digest       |
 |                       | |  |  Directory    |    cache for dir       |
 +-----------------------+ |  |  path, dir    |    entry (if not       |
                           |  |  entry file   |    pinned)             |
                           |  |  name         |                        |
                           |  |               | +--------------------+ |
                           |  +---------------->|digest_cache_create | |
                           +--------------------|                    | |
                                              | +--------------------+ |
                                 File digest  |                        |
                                 cache        | 4. Return digest       |
                                              |    cache (if not       |
                                              |    pinned)             |
                                              |                        |
                                              +------------------------+

As mentioned, digest_cache_dir_lookup_digest() iterates on the directory
entries not indexed yet, or indexed after the number read at the beginning
of the lookup.

If the file digest cache is not pinned with a directory reference in the
directory entry, digest_cache_dir_lookup_digest() calls
digest_cache_dir_entry_create() (not shown for simplicity in the picture),
which calls digest_cache_create() to obtain a digest cache for that
directory entry.

Then, digest_cache_dir_entry_create() adds the digests in the new file
digest cache to the directory digest cache hash table, increases the
number of processed directory entries in the directory digest cache, and
set that number in the directory entry with the newly pinned digest cache.

Finally, digest_cache_dir_lookup_digest() performs the lookup in the
directory entry digest cache (newly pinned or not), and returns the digest
cache to the caller if the queried digest is found in it.


Digest Cache Verification module unit
-------------------------------------

Setting verification data
~~~~~~~~~~~~~~~~~~~~~~~~~

The figure below shows more in detail the process of setting verification
data introduced in section :ref:`verif_data_set`.

::

                                   +-----------------------------------+
                                   |             populate              |
                                   |                                   |
                                   | 3. Get digest cache               |
                                   |    indexed by file                |
                                   |    descriptor                     |
                                   +-----------------------------------+
                                           |
                                           |
                                   +-------|---------------------------+
                                   |       |       verif               |
                                   |       |                           |
                      Digest list  |       | File digest cache         |
                      file         |       |                           |
 +------------------+ descriptor,  |       | 4. Set verification       |
 |    Integrity     | Verification |       |    data                   |
 |     Provider     | data (ID #N) |       v                           |
 |                  |              | +------------------------+        |
 |  2. Measure/     |-------------->>| digest_cache_verif_set |------+ |
 |     appraise     |              | +------------------------+      | |
 |                  |              |                                 | |
 |                  |              |                                 | |
 +------------------+              | File digest cache               | |
          ^                        | |-- Verification data (ID #1)   | |
          ^ Digest list file       | `-- Verification data (ID #N) <-+ |
          | descriptor,            |                                   |
          | Digest list content    |                                   |
          |                        +-----------------------------------+
          | 1. Evaluate kernel
          |    post read
          |
          |
          |
 +--------------------+
 | LSM infrastructure |
 +--------------------+

The LSM infrastructure sends the digest list content read from the kernel
to the Integrity Provider. The latter evaluates the digest list
(measurement and/or appraisal) and then calls digest_cache_verif_set() with
the digest list file descriptor.

digest_cache_verif_set() retrieves the file digest cache indexed by file
descriptor by the populate unit, and adds the requested verification data
to that digest cache.

Getting verification data
~~~~~~~~~~~~~~~~~~~~~~~~~

The figure below shows the workflow for getting the verification data.

::

 +--------------------------+
 |      Integrity User      |
 +--------------------------+
      ^                 |
      ^ Verification    | Verif ID #N,
      | data (ID #N)    | Digest cache serial
      |                 |
      |                 |
      | 4. Return       |
      |    verification |
      |    data         |
      |                 |
 +---------------------------------------------------------------------+
 |    |                 v         verif                                |
 |    |                 v      2. Read verification data               |
 | +------------------------+                                          |
 | |digest_cache_verif_read |---------------------------------------+  |
 | +------------------------+                                       |  |
 |    |           ^           |                                     |  |
 |    |           |           |     File digest cache               |  |
 |    |           |           |     |-- Verification data (ID #1)   |  |
 |    |           |           |     `-- Verification data (ID #N) <-+  |
 |    |           |           |                                        |
 +----|-----------|-----------|----------------------------------------+
      |           |           |
      | Digest    | File      | File digest
      | cache     | digest    | cache
      | serial    | cache     |
      |           |           |
 +---------------------------------------------------------------------+
 |    |           |           |   main                                |
 |    |           |           |                                        |
 |    v           |           | 3. Release digest                      |
 | +-------------------+      |    cache                               |
 | | digest_cache_get_ |      |                                        |
 | |    from_serial    |      |                                        |
 | +-------------------+      v                                        |
 |                          +------------------+                       |
 | 1. Get digest cache      | digest_cache_put |                       |
 |    from serial           +------------------+                       |
 |                                                                     |
 +---------------------------------------------------------------------+

The Integrity User calls digest_cache_verif_read() to read verification
data from the passed digest cache serial.

digest_cache_verif_read() first obtains a temporary digest cache reference
from the serial, searches the verification data with the passed verifier
ID, releases the temporary reference, and returns the verification data to
the caller.


Digest Cache Modification module unit
-------------------------------------

Marking a digest cache as reset
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The reset unit is responsible to mark a digest cache as reset depending on
the events reported by the VFS with fsnotify to the marked inodes, as
depicted in the figure below.

::

 +--------------------+
 |  Other Components  |
 +--------------------+
          |
          | Digest list or directory inode
          v 1A. Write/truncate/unlink/rename/dir entry change
          v
 +--------------------+
 |        VFS         |
 +--------------------+
          |       |  1B. Free inode
          |       +-------------------------------------+
          |                                             |
 +--------|---------------------------------------------|--------------+
 |        v                       reset                 |              |
 |        v                                             |              |
 | +----------------------+   3. Set RESET bit          v              |
 | | digest_cache_handle_ |                             v              |
 | |     inode_event      |-------------------> Digest cache [RESET]   |
 | +----------------------+                                            |
 |     |              ^                                                |
 |     |              |                                                |
 +-----|--------------|------------------------------------------------+
       | Digest list  | Digest cache
       | or directory |
       | inode        |
       |              |
 +-----|--------------|------------------------------------------------+
 |     |              |           main                                 |
 |     v              |   2. Retrieve storage reference                |
 |                                                                     |
 +---------------------------------------------------------------------+

Resetting a digest cache can occur due to the following causes:

- Write/truncate/unlink/rename/dir entry change: these operations affect
  the digests in the file and directory digest caches;

- Free inode: this operation causes the digest cache to be detached from
  the evicted inode and to stop receiving notifications about underlying
  file/directory content changes.

When one of those events occur, the digest cache is marked as reset and it
is not suitable anymore for digest lookup.


Updating prefetching preferences
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The reset unit also processes changes in the prefetching preferences in the
default digest list directory, as depicted in the figure below.

::

 +--------------------+
 |  Other Components  |
 +--------------------+
          |
          | Directory inode
          v 1. Set/remove xattr (trusted.digest_cache.prefetch)
          v
 +--------------------+
 |        VFS         |
 +--------------------+
          |
 +--------|------------------------------------------------------------+
 |        v                       reset                                |
 |        v                                                            |
 | +----------------------+                                            |
 | | digest_cache_handle_ |   2. Update inode mark flags               |
 | |     inode_event      |                                            |
 | +----------------------+                                            |
 +---------------------------------------------------------------------+

If the trusted.digest_cache.prefetch is set/removed,
digest_cache_handle_inode_event() clears the DIG_PREFETCH_CHECKED and
DIG_PREFETCH_ENABLED flags in the digest cache mark of the default
directory inode.

Currently, due to the coarse granularity of fsnotify events, changing
the xattr is considered as a attribute change, which also causes the
directory digest cache to be reset.


Updating file to verify digest list link
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Finally, the reset unit processes trusted.digest_cache.list xattr changes
that could affect the link between file to verify and the digest list. It
is done as depicted in the figure below.

::

 +--------------------+
 |  Other Components  |
 +--------------------+
          |
          | File to verify inode
          v 1. Set/remove xattr (trusted.digest_cache.list)
          v
 +--------------------+
 |        VFS         |
 +--------------------+
          |
 +--------|------------------------------------------------------------+
 |        v                       reset                                |
 |        v                                                            |
 | +----------------------+                                            |
 | | digest_cache_handle_ |                                            |
 | |     inode_event      |                                            |
 | +----------------------+                                            |
 |        |                                                            |
 +--------|------------------------------------------------------------+
          | File to verify inode    2. Clear all cached results
          |                            and bump xattr generation
          |
 +--------|------------------------------------------------------------+
 |        |                      result                                |
 |        v                                                            |
 | +----------------------+                                            |
 | | digest_cache_result_ |                                            |
 | |       changed        |                                            |
 | +----------------------+                                            |
 +---------------------------------------------------------------------+

When trusted.digest_cache.list changes (now still together with other file
attribute changes), digest_cache_handle_inode_event() clears the cached
results, obtained with the previous digest list link.


Bumping the global sequence number
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Another way to mark a digest cache as reset is to bump the global sequence
number after the current value has been assigned to the digest cache at
creation time. This can happen in two cases, as depicted in the figure
below.

::

 +---------------+      +-----------------+         +------------------+
 |    System     |      | sysfs           |         | main             |
 | Administrator |---->>| Default digest  |-------->| global seq_num   |
 +---------------+      | list path       |         |        ^         |
                        +-----------------+         +--------|---------+
                                                             |
                        1A. Bump on default path change      |
                                                             |
                      +--------------------------------------|---------+
                      | reset                                |         |
                      |   1B. Bump on global reset           |         |
 +----------------+   |                                      |         |
 |                |   |   +------------------------+         |         |
 | Integrity User |----->>| digest_cache_reset_all |---------+         |
 |                |   |   +------------------------+                   |
 +----------------+   |                                                |
                      +------------------------------------------------+

The global sequence number is bumped on default digest list path change by
the System Administrator, or by explicit request of an Integrity User, to
be able to revalidate all the digest caches by calling
digest_cache_reset_all().


Handling a digest cache reset
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Whenever a digest cache is found reset by the main unit,
digest_cache_create() releases the old dig_owner in the digest cache mark
of the digest list or directory inode.

The htable unit never returns as a positive lookup result a reset digest
cache. _digest_cache_lookup_digest() retries the lookup if the returned
digest cache is reset (since the old dig_owner is replaced). Also,
digest_cache_dir_lookup_digest() resets the directory digest cache if a
directory entry digest cache is found reset (to cover the inode eviction
case, where it is not done).

The Integrity Users notice a reset with the result unit.


Querying for digest cache reset
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The figure below shows how the result unit queries for a digest cache reset
by calling digest_cache_check_reset().

::

                                                    +------------------+
                                                    | main             |
                                                    | global seq_num   |
                                                    +------------------+
                                                              |
                                                              |
                      +---------------------------------------|--------+
                      | reset                                 |        |
                      |             +-------------------------+        |
 +--------+           |             |              2. Check digest     |
 | result | Digest    |             |                 cache seq_num    |
 |        | cache,    |             v                 equal to global  |
 |        | check_path| +------------------------+    seq_num, mark as |
 |        |------------>|digest_cache_check_reset|    reset if not     |
 |        |<------------|                        |                     |
 |        |           | +------------------------+                     |
 |        | True/false|         ^                                      |
 +--------+           |         | 1. Check digest cache                |
                      |         |    marked as reset                   |
                      | Digest cache [RESET] <- - - - - - - - - - -+   |
                      | |-- path_str --------+                     :   |
                      | `-- seq_num          |                     :   |
                      |                      v                     :   |
                      |             Digest list or directory inode :   |
                      |             digest_cache_mark              :   |
                      |             |-- dig_owner - - - - - - - - -+   |
                      |             `-- ...                            |
                      |                                                |
                      | 3. Look up digest list inode by path_str,      |
                      |    check digest cache equal to dig_owner,      |
                      |    mark as reset if not (optional)             |
                      |                                                |
                      +------------------------------------------------+

digest_cache_check_reset() performs three checks to report to the result
unit if a digest cache has been reset:

1. Check if the digest cache has been marked as reset due to modification
   of the digest list or digest list directory;

2. Check if the digest cache sequence number, taken from the global
   sequence number when the digest cache was created, is equal to the
   current value of the global sequence number; if not the default path
   changed, or all digest caches were reset since the digest cache creation
   and thus the digest cache is marked as reset;

3. Optionally resolve the digest cache path string with the VFS to the
   digest list or directory inode, and compare the dig_owner field in the
   digest_cache_mark structure with the digest cache; the check is optional
   because the VFS lookup is a computationally expensive operation; if the
   resolved inode and the digest list or directory inode mismatch, the
   digest cache is marked as reset.


Digest Cache Result unit
------------------------

Getting and setting result
~~~~~~~~~~~~~~~~~~~~~~~~~~

The goal of the result unit is to cache the results of the queries made for
a given file to verify, and spare the computation needed to find the same
digest cache during the next queries. Each result includes the digest
algorithm and type of the query, and the serial of the found digest cache
on positive lookup.

The workflow to get and set a result is depicted in the figure below.

::

 +-----------------+            +--------------------------------------+
 |     htable      | 1A. Get    |                result                |
 |                 |     result |                    2. Check digest   |
 | +-------------+ | Digest     |                       cache reset    |
 | |             | | algo/type  |                                      |
 | |             | |            | +-------------+    +-------------+   |
 | |             |--------------->|digest_cache_|--->|digest_cache_|-+ |
 | |             |<---------------| result_get  |<-+ |result_check | | |
 | |             | |            | +-------------+  | +-------------+ | |
 | |             | | Digest     |                  |        |        | |
 | |             | | cache      |                  |        |        | |
 | |             | | (from      |                  |        |        | |
 | |             | | serial,    |                  |        v        | |
 | |             | | released   |                  | +-------------+ | |
 | |digest_cache_| | by htable) |                  | |digest_cache_| | |
 | |lookup_digest| |            |                  | | result_del  | | |
 | |             | | Digest     |                  | +-------------+ | |
 | |             | | algo/type, |                  |        |        | |
 | |             | |            | +-------------+  |        |        | |
 | |             |--------------->|digest_cache_|  |        |        | |
 | |             | | digest     | | result_set  |  |        |        | |
 | |             | | cache      | +-------------+  |        |        | |
 | |             | | serial,    |       |          |        |        | |
 | |             | | xattr gen  |       |          |        |        | |
 | |             | |            |       v          |        |        | |
 | |             | | 1B. Set    | Lookup results --+        |        | |
 | |             | |     result | |-- algo, type, serial <--+        | |
 | +-------------+ |            | `-- ...                            | |
 |                 |            |                                    | |
 +-----------------+            | 3. Delete result (if digest        | |
                                |    cache reset)                    | |
                                +------------------------------------|-+
                                                                     |
                                +------------------------------------|-+
                                |                reset               | |
                                |                    +-------------+ | |
                                |                    |digest_cache_| | |
                                |                    | check_reset |<+ |
                                |                    +-------------+   |
                                +--------------------------------------+

digest_cache_lookup_digest() attempts to find an already stored result with
matching digest algorithm and type. If such result exists,
digest_cache_result_get() invokes digest_cache_result_check(), to check if
the result can be used.

digest_cache_result_check() acquires a temporary digest cache reference
from the digest cache serial in the result with
digest_cache_get_from_serial(), and calls digest_cache_check_reset() to
check if the digest cache is reset. If it is, digest_cache_result_check()
releases the temporary reference and deletes the result, otherwise it
returns the temporary reference to digest_cache_lookup_digest().

After performing a successful query, digest_cache_lookup_digest() calls
digest_cache_result_set() to store a new result. It also passes the xattr
generation taken before executing the query, so that the result is not
stored if it does not match with the current generation taken from the
digest cache mark of the file to verify inode.


Handling file to verify attribute changes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When a file to verify attribute changes (possibly the
trusted.digest_cache.list xattr, affecting the link with the digest list),
digest_cache_handle_inode_event() from the reset unit calls
digest_cache_result_changed() to delete all the current results, as
depicted in the figure below.

::

 +---------------------------------------------------------------------+
 | result                                                              |
 |                                         +----------------------+    |
 |                                         | digest_cache_result_ |<-+ |
 |                                         |       changed        |  | |
 |                                         +----------------------+  | |
 |                                                    |              | |
 | Lookup results <-----------------------------------+              | |
 | |-- algo, type, serial                                            | |
 | `-- ...                    2. Delete all results and              | |
 |                               increment xattr generation          | |
 +-------------------------------------------------------------------|-+
                                                                     |
 +-------------------------------------------------------------------|-+
 | reset                                                             | |
 |                                         +----------------------+  | |
 | 1. Handle file to verify                | digest_cache_handle_ |--+ |
 |    attrib change                        |     inode_event      |    |
 |                                         +----------------------+    |
 +---------------------------------------------------------------------+


Lookup result revalidation
~~~~~~~~~~~~~~~~~~~~~~~~~~

The Result unit allows the Integrity User to revalidate a previously
obtained result, by calling digest_cache_lookup_revalidate(), whose
workflow is depicted as follows.

::

 +------------------+
 |  Integrity User  |
 +------------------+
     ^           |  Digest algo, digest type, digest cache serial,
     ^ Revalidate|  check_path
     | yes/no    |
     |           |  1. Revalidate result
     |           |
 +---|-----------v-----------------------------------------------------+
 |   |           v   result                    2. Get digest cache     |
 | +--------------------+   Digest algo/type   +----------------+      |
 | |digest_cache_lookup_|--------------------->| digest_cache_  |      |
 | |     revalidate     |<---------------------|   result_get   |      |
 | +--------------------+   Digest cache       +----------------+      |
 |                          (from serial,         ^     |      ^       |
 | 4. Compare returned      released by result)   |     |      |       |
 |    with passed serial                          |     |      |       |
 |    (revalidate on                              |     |      |       |
 |    mismatch)             Lookup results -------+     |      |       |
 |                          |-- algo, type, serial      |      |       |
 |                          `-- ...                     |      |       |
 |                                        Digest cache, |      | Reset |
 |                                        check_path    |      | yes/no|
 +------------------------------------------------------|------|-------+
                                                        |      |
                                        +---------------|------|-------+
                                        | reset         |      |       |
                                        | 3. Check      |      |       |
                                        |    digest     |      |       |
                                        |    cache      |      |       |
                                        |    reset      |      |       |
                                        |               v      |       |
                                        |      +----------------+      |
                                        |      | digest_cache_  |      |
                                        |      |  check_reset   |      |
                                        |      +----------------+      |
                                        +------------------------------+

digest_cache_lookup_revalidate() takes as argument the query parameters
(digest type and algorithm), and the digest cache serial returned by
digest_cache_lookup_digest(). It first calls digest_cache_result_get(), to
obtain an existing result with the matching criteria.
digest_cache_result_get() checks if the digest cache is reset.

Finally, if a result is found, digest_cache_lookup_revalidate() compares
the serial of the returned digest cache with the one passed as argument.
Revalidation is required if either no digest cache was returned or the
serials don't match.

digest_cache_lookup_revalidate() also accepts the check_path argument,
which adds in addition to the steps above the check of whether the digest
cache is still attached to its path.


Digest Cache Debugging module unit
----------------------------------

The debug unit, which implements the Digest Cache Debugging module, acts as
an interface between the Tester and the Integrity Digest Cache, and let the
Tester communicate with the other units via the implemented commands. The
debug unit workflow is depicted in the figure below.

::

 +----------+
 |  Tester  |
 +----------+
    ^                   |
    ^ Command result    | Test commands
    |                   |
    | 7. Return and     | 2. Send test command
    |    check result   |
 +--|-------------------|--+    +--------------------------------------+
 |  |  debug            |  |    | Other units                          |
 |  |                   |  |    |                                      |
 |  |                   v  |    | 4. Invoke units                      |
 |  |                   v  |    |                                      |
 | +---------------------+ |    | +----------------------------------+ |
 | | digest_cache_debug_ |------->|digest_cache_get                  | |
 | |        store        |<-------|digest_cache_lookup_digest_noretry| |
 | +---------------------+ |    | |digest_cache_put                  | |
 |                  |      |    | |digest_cache_lookup_digest        | |
 | 3. Parse test    |      |    | |digest_cache_lookup_revalidate    | |
 |    command       |      |    | +----------------------------------+ |
 |                  |      |    |                                      |
 | 6. Store state   |      |    |                                      |
 |                  |      |    |                                      |
 |                  v      |    |                                      |
 | State                   |    |                                      |
 | |-- Digest cache        |    |                                      |
 | |-- Last query params   |    |                                      |
 | |   and result          |    |                                      |
 | |-- Enabled Integrity   |    |                                      |
 | |   Providers           |    |                                      |
 | |-- Verifier data to    |    |                                      |
 | |   print               |    |                                      |
 | `-- Prefetch data       |    |                                      |
 |        ^                |    |                                      |
 | +--------------+        |    |                                      |
 | |  Integrity   |        |    |                                      |
 | |  Providers   |        |    | +----------------------------------+ |
 | |  (filename,  |-------------->|      digest_cache_verif_set      | |
 | |   number,    |        |    | +----------------------------------+ |
 | |  prefetch)   |        |    | 5. Supply verification data          |
 | +--------------+        |    |                                      |
 |                         |    +--------------------------------------+
 | 1. Attach to            |
 |    security_kernel_     |
 |    post_read_file       |
 +-------------------------+

First, the debug unit attaches a hook to security_kernel_post_read_file
with a kprobe (the LSM infrastructure does not allow plugging in external
modules), to be able to act as Integrity Provider and supply verification
data for the newly created digest caches. The kprobe depends on
CONFIG_HAVE_REGS_AND_STACK_ACCESS_API. The debug unit itself implements
three Integrity Providers called filename, number and prefetch, which are
enabled at discretion of the Tester.

The filename and number providers write respectively the digest list file
name and the numerical file name suffix as verification data to the new
digest caches. The prefetch provider writes the digest list file name of
all digest caches created during the test in an internal buffer (prefetch
data), so that the debug unit can report later in which order the digest
lists were read. As mentioned in section :ref:`digest_cache_locking`,
writing/reading the prefetch data is protected with the prefetch_lock spin
lock.

Then, a Tester sends a test command among the ones listed in section
:ref:`debug_api` to the debug unit via a write to the exposed debug
interface. The write method is implemented by digest_cache_debug_store().
The latter parses the test command and determines the operation to do and
possibly invokes one of the functions implemented by the other units.

Finally, digest_cache_debug_store() stores the obtained data as the state,
and returns the test command result to the Tester, which evaluates it.

In order to read the debug verification data from the digest cache stored
in the state (when a looked up digest is found) or the prefetch data, the
Tester executes the workflow depicted in the figure below.

::

 +----------+
 |  Tester  |
 +----------+
    ^                   |
    ^ Verification/     | 1. Request verifier output
    | prefetch data     |
    | 4. Return         |
    |    verifier       |
    |    output         |
 +--|-------------------|--+    +--------------------------------------+
 |  |  debug            |  |    | Other units                          |
 |  |  2. Handle        |  |    |                                      |
 |  |     request       v  |    | +-------------------------+          |
 |  |                   v  | +--->| digest_cache_verif_read |          |
 | +---------------------+ | |  | +-------------------------+          |
 | | digest_cache_debug_ |---+  | 3A. Obtain verification              |
 | |        show         | |    |     data                             |
 | +---------------------+ |    +--------------------------------------+
 |                  ^      |
 |                  |      |
 | 3B. Read         |      |
 |     prefetch     |      |
 |     data         |      |
 |                  |      |
 | State                   |
 | |-- Digest cache        |
 | |-- Last query params   |
 | |   and result          |
 | |-- Enabled Integrity   |
 | |   Providers           |
 | |-- Prefetch data       |
 | `-- Verifier data to    |
 |     print               |
 |                         |
 +-------------------------+

The Tester performs a read in the debug interface, implemented by
digest_cache_debug_show(). The verification data or prefetch data to read
is selected with the DIGEST_CACHE_SET_VERIF command before the read.

digest_cache_debug_show() reads the verification data by calling
digest_cache_verif_read() or prefetch data and returns them to the Tester,
which evaluates them depending on the previous test command executed.
