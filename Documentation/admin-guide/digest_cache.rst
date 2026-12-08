.. SPDX-License-Identifier: GPL-2.0 OR MIT

====================================
Integrity Digest Cache Configuration
====================================

Regular setup
=============

Follow these steps to configure the Integrity Digest Cache:

1. *Generate the digest lists*: use the appropriate tools, such as
   `digest-cache-tools <digest_cache_tools_>`_, to generate the digest
   lists with the digests to be matched;

2. *Set digest list xattr (optional)*: for each file to verify whose digest
   is in the digest list, add the trusted.digest_cache.list xattr with the
   file name of the digest list, to retrieve a digest list faster (it can
   be done also automatically with digest-cache-tools);

3. *Define the Integrity User policy*: define a new policy in the Integrity
   User (e.g. IMA, IPE, BPF LSM) with the rules to use the Integrity Digest
   Cache and to evaluate the digest lists;

4. *Set digest list default location*: ensure that the digest lists are in
   the default digest list location or that the default location is set at
   boot-time before the Integrity User accesses the files to verify; the
   default location must be on a filesystem where all modifications go
   through the local VFS (can be enforced by the Integrity Provider
   evaluating the digest lists only if the filesystem is suitable);

5. *Enable prefetching (optional)*: if prefetching is desired, set the
   trusted.digest_cache.prefetch xattr to the single character 1 as the
   value for the directory containing the digest lists.


Performance tuning
==================

The :doc:`Integrity Digest Cache documentation
</filesystems/digest_cache/index>` discusses different digest list
lookup models and can be used as guidance for performance tuning. The
fastest method to retrieve a digest list is the collaborative model where
every file to verify has the trusted.digest_cache.list xattr with the
digest list file name to use.

However, in both the collaborative with prefetching and non-collaborative
cases, the digest list lookup can incur a significant delay due to the need
to process many digest lists before the one actually containing the queried
digest.

The solution is depicted in the figure below.

::

 Before performance tuning:              After performance tuning:

 /etc/digest_lists                       /etc/digest_lists
 |-- tlv-digest-list-X <-- prefetched    |-- 0-tlv-digest-list-Z <-- (*)
 |-- tlv-digest-list-Y <-- prefetched    |-- 1-tlv-digest-list-X
 `-- tlv-digest-list-Z <-- (*)           `-- 2-tlv-digest-list-Y

                                         No digest lists to prefetch

 (*) Digest of file to verify is here

If the digest list containing the digest of the file to verify
(tlv-digest-list-Z) comes last in directory order, tlv-digest-list-X and
tlv-digest-list-Y need to be prefetched first (left side).

Performance tuning consists of prepending a sequence number to the digest
list file name to influence how digest lists are searched. After prepending
the sequence numbers (right side), tlv-digest-list-Z (now
0-tlv-digest-list-Z) is the first to be searched, so there won't be a
delay.

The condition for the performance tuning to work is that the order in which
digest lists are searched is approximately the same. There can be small
differences (for example due to parallel system services start) resulting
in the prefetching of a few digest lists.

A possible source where to check how digest lists are accessed is the IMA
measurements list. The sequence numbers can reflect the order in which
digest lists appear in the measurements list.

The performance tuning workflow is the following:

1. *Boot the system with collaborative lookup*: boot the system after
   performing the regular setup workflow (with step 2 and without step 5);

2. *Obtain the IMA measurements list*: obtain the IMA measurements list
   (with a policy to use digest caches) to see in which order digest lists
   are accessed;

3. *Add digest list file name prefix*: prepend the appropriate sequence
   number to the accessed digest lists to make them be accessed in the same
   order as when they were measured;

4. *Update files to verify xattr*: set the updated digest list file name in
   the trusted.digest_cache.list xattr of the files to verify.


.. _digest_cache_tools: https://github.com/linux-integrity/digest-cache-tools/tree/dev
