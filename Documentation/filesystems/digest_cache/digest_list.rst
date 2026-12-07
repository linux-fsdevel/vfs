.. SPDX-License-Identifier: GPL-2.0 OR MIT

===========
Digest list
===========

.. _digest_list_format:

Digest list format
==================

In order to create a digest cache, the Integrity Digest Cache must be able
to parse the digest list format. Currently, it supports (built-in or as a
kernel module) the tlv digest list format.

The layout of a tlv digest list is the following::

 [field: TLV_DIGEST_LIST_ALGO, length, value]
 [field: TLV_DIGEST_LIST_DIGEST_TYPE, length, value]
 [field: TLV_DIGEST_LIST_NUM_ENTRIES, length, value]
 [field: TLV_DIGEST_LIST_ENTRY#1, length, value (below)]
  |- [TLV_DIGEST_LIST_ENTRY_DIGEST#1, length, file digest]
  |- [TLV_DIGEST_LIST_ENTRY_PATH#1, length, file path]
 [field: TLV_DIGEST_LIST_ENTRY#N, length, value (below)]
  |- [TLV_DIGEST_LIST_ENTRY_DIGEST#N, length, file digest]
  |- [TLV_DIGEST_LIST_ENTRY_PATH#N, length, file path]

The supported fields are the following:

- *TLV_DIGEST_LIST_ALGO*: digest algorithm;

- *TLV_DIGEST_LIST_DIGEST_TYPE*: digest type;

- *TLV_DIGEST_LIST_NUM_ENTRIES*: number of TLV_DIGEST_LIST_ENTRY records;

- *TLV_DIGEST_LIST_ENTRY*: nested TLV data structure describing a file
  entry;

- *TLV_DIGEST_LIST_ENTRY_DIGEST (nested)*: file digest;

- *TLV_DIGEST_LIST_ENTRY_PATH (nested)*: file path.

The parser is simpler and extensible (it only requires to implement a parse
callback for the new field).


.. _digest_list_convention:

Digest list naming convention
=============================

The Integrity Digest Cache expects the digest list file name to be in the
following format::

 [<seq_num>-]<digest list format>-<file name suffix>

The first field *seq_num* is optional, and contains a numeric value to
describe in which order digest lists are looked up or prefetched in the
default digest list directory. Prefetching is done in ascending order. If
*seq_num* is not specified, the sequence is OS implementation-dependent.

The second field *digest list format* describes the format of the digest
list, so that it can be parsed appropriately.

The third field *file name suffix* can be anything.


Digest list and directory extended attributes
=============================================

The Integrity Digest Cache defines two extended attributes for the digest
lists and the digest list directory:

- *trusted.digest_cache.list*: it is the label for files to verify
  containing the digest list file name with respect to the digest list
  directory;

- *trusted.digest_cache.prefetch*: it is the label for the digest list
  directory defining whether digest list prefetching is enabled (value: 1)
  or disabled (value: 0).
