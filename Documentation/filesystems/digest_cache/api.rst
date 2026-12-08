.. SPDX-License-Identifier: GPL-2.0 OR MIT

===
API
===

The Integrity Digest Cache interfaces are represented in the figure below.

::

 +--------------------+                            +--------------+
 |   Integrity User   |                            |  Integrity   |
 +--------------------+                            |   Provider   |
          | Client API                             +--------------+
          +---------------+---------------+                |
          |               |               |                | Client API
          |               |               |                |
          |               |               |                |
 +--------v---------------v---------------v----------------|--------+
 |        v               v               v                |        |
 | +------------+  +------------+  +------------+          |        |
 | |   Lookup   |  |   Result   |  |Verification|          |        |
 | |   Module   |  |   Module   |  |   Module   |<<--------+        |
 | +------------+  +------------+  +------------+                   |
 |                                                                  |
 |                                          Integrity Digest Cache  |
 | +------------+  +------------+  +------------+  +--------------+ |
 | | Debugging  |  | Management |  |Modification|  |Initialization| |
 | |   Module   |  |   Module   |  |   Module   |  |    Module    | |
 | +------------+  +------------+  +------------+  +--------------+ |
 |        ^               ^               ^               ^         |
 +--------^---------------^---------------^---------------^---------+
          | Debug API     | Path API      | Modification  | Parser API
          |               |               | API           |
          |               |               |               |
     +--------+   +---------------+    +-----+     +-------------+
     | Tester |   |     System    |    | VFS |     |   External  |
     +--------+   | Administrator |    +-----+     | Digest List |
                  +---------------+       ^        |    Parser   |
                                          :        +-------------+
                                          :               ^
                                          :               :
                                          v               v
                                     Digest lists (DEB, RPM, Flatpak)

 -->>  API call
  :    Data exchange

Client API
==========

The Client API is used by the Integrity Users to query a digest, revalidate
the result (including to check if the digest cache is still attached to its
path), and to obtain the integrity of the digest lists, and by the
Integrity Providers to report about the integrity of the digest lists. It
also allows Integrity Users and Providers to determine if they can nest
their mutexes (yes, if they are invoked by the Integrity Digest Cache).

.. kernel-doc:: fs/digest_cache/main.c
		:identifiers: digest_cache_managed_file

.. kernel-doc:: fs/digest_cache/result.c
		:identifiers: digest_cache_lookup_revalidate

.. kernel-doc:: fs/digest_cache/htable.c
		:identifiers: digest_cache_lookup_digest

.. kernel-doc:: fs/digest_cache/verif.c
		:identifiers: digest_cache_verif_set digest_cache_verif_read

All Client API functions might sleep, and must not be called under RCU
read lock or with spinlocks held, except for digest_cache_verif_set(),
which can be called from non-sleepable context with the appropriate
allocation flags.


Path API
========

The Path API is used by the System Administrator to change the default
digest list location.

.. kernel-doc:: fs/digest_cache/sysfs.c
		:identifiers: default_path_store default_path_show


Parser API
==========

The Parser API is used to register/unregister an external digest list
parser, and to parse the supplied digest list content, and to add the
extracted digests to the digest cache. The Integrity Digest Cache natively
supports the tlv format.

.. kernel-doc:: fs/digest_cache/parsers.c
		:identifiers: digest_cache_register_parser
			      digest_cache_unregister_parser

.. kernel-doc:: fs/digest_cache/htable.c
		:identifiers: digest_cache_htable_init
			      digest_cache_htable_add
			      digest_cache_htable_lookup


Modification API
================

The Modification API is used by the VFS to notify the Integrity Digest
Cache about a modification of a file to verify, digest list or digest list
directory. It is also used by the Integrity Users to globally reset all the
digest caches, following a policy update.

Finally, it is used by the System Administrator to modify the directory
prefetching preference.

.. kernel-doc:: fs/digest_cache/reset.c
		:identifiers: digest_cache_handle_inode_event
			      digest_cache_reset_all


.. _debug_api:

Debug API
=========

The Debug API allows a Tester to submit a debugging command impersonating
the different actors of the Integrity Digest Cache. The debugging commands
can be sent to the /sys/kernel/digest_cache_debug interface.

The syntax of each debugging command is the following::

 command|param #1|…|param #N

The Digest Cache Debugging module supports three Testing Integrity
Providers:

- *VERIF_FILENAME*: writes the digest list file name as verification data
  in the digest cache;

- *VERIF_NUMBER*: writes the file name suffix (number) as verification data
  in the digest cache;

- *VERIF_PREFETCH*: writes the prefetched/read digest list file name in a
  global buffer.

The supported commands are the following:

- *DIGEST_CACHE_GET*: get a digest cache

- *DIGEST_CACHE_LOOKUP_DIGEST_NORETRY*: lookup a digest and get serial

- *DIGEST_CACHE_PUT*: put digest cache

- *DIGEST_CACHE_LOOKUP_DIGEST*: Lookup a digest and handle -EAGAIN

- *DIGEST_CACHE_LOOKUP_REVALIDATE*: revalidate a lookup result

- *DIGEST_CACHE_ENABLE_VERIF*: enable a verifier

- *DIGEST_CACHE_DISABLE_VERIF*: disable a verifier

- *DIGEST_CACHE_SET_VERIF*: set verifier to read the output from

- *DIGEST_CACHE_GET_PUT*: do a sequence of digest cache get and put

The Debug API also includes functions that are meant to be used internally
for testing.

.. kernel-doc:: fs/digest_cache/main.c
		:identifiers: digest_cache_get digest_cache_put

.. kernel-doc:: fs/digest_cache/htable.c
		:identifiers: digest_cache_lookup_digest_noretry
