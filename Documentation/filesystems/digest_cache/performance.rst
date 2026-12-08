.. SPDX-License-Identifier: GPL-2.0 OR MIT

===========
Performance
===========

System specification
====================

The tests have been performed on a Fedora 45 virtual machine with 4 cores
(AMD EPYC-Rome, no hyperthreading), 16 GB of RAM, no TPM/TPM passthrough/
emulated. The QEMU process has been pinned to 4 real CPU cores isolated
from the host and its priority was set to -20. The emulated TPM also runs
in an isolated CPU core, together with the QEMU threads.


Benchmark methodology
=====================

The Integrity Digest Cache has been tested with an ad-hoc benchmark tool
that creates 20000 files with a random size up to 100 bytes and randomly
adds their digest to one of 303 digest lists. The number of digest lists
has been derived from the ratio (66) digests/packages (124174/1883) found
in a testing virtual machine (hence, 20000/66 = 303). IMA signatures have
been done both with RSA-4096 and ECDSA NIST P-384.

The benchmark tool then creates a list of 20000 files to be accessed,
randomly chosen (there can be duplicates). This is necessary to make the
results reproducible across reboots (by always replaying the same
operations). The benchmark reads (sequentially and in parallel) the files
from the list 2 times, flushing the kernel caches before each read.

Each test has been performed 3 times, and the average value is taken.


IMA policies
============

The following IMA policies were used for the benchmark.


IMA measurement policy: no cache

::

 measure func=FILE_CHECK fowner=2001 pcr=12


IMA measurement policy: cache

::

 measure func=DIGEST_LIST_CHECK
 measure func=FILE_CHECK fowner=2001 digest_cache=data pcr=12


IMA appraisal policy: no cache

::

 appraise func=FILE_CHECK fowner=2001


IMA appraisal policy: cache

::

 appraise func=DIGEST_LIST_CHECK
 appraise func=FILE_CHECK fowner=2001 digest_cache=data


IMA measurement results
=======================

Sequential
----------

This test was performed reading files sequentially, and waiting for the
current read to terminate before beginning a new one.

::

                      +-------+------------------------+------------------+
                      | meas. | time no/p/vTPM (sec.)  | IMA + cache (KiB)|
 +--------------------+-------+------------------------+------------------+
 | no cache           | 12233 | 20.98 / 97.49 / 35.37  | 7080.8 + 0       |
 +--------------------+-------+------------------------+------------------+
 | cache, no prefetch |   304 | 21.31 / 23.63 / 21.71  | 2296.7 + 3286.2  |
 +--------------------+-------+------------------------+------------------+
 | cache, prefetch    |   304 | 21.35 / 23.46 / 21.71  | 2296.7 + 4058.7  |
 +--------------------+-------+------------------------+------------------+

The table shows that 12233 measurements (boot_aggregate + files) have been
made without the digest cache, and 304 with the digest cache
(boot_aggregate + digest lists).

The Integrity Digest Cache has 1.6% and 1.8% measurement overhead in terms
of pure performance (without and with prefetching), compared to IMA alone.

With a physical TPM, the advantage of doing fewer PCR extends translates
into a 75.8% and 75.9% performance gain in favor of the Integrity Digest
Cache.

With an emulated TPM, the performance gain is reduced to 38.6% without and
with prefetching, due to the less time needed for the PCR extend. The
prefetching mechanism does not add a noticeable overhead.

In terms of memory allocation, IMA with the Integrity Digest Cache saves
respectively 21.2% and 10.2% compared to IMA alone. The saving decreases
to 19% and 7.8% if using a kernel without the Integrity Digest Cache
enabled (because even if not used, it stores the found digest cache serial
and the mask of PCRs for the new-style measurement list).

The memory usage by IMA alone can be seen in the following table.

::

 +--------------------------------------+-------+--------+----------+
 | Object (allocation)                  |  Size |  Count |      KiB |
 +--------------------------------------+-------+--------+----------+
 | PCR bank digests (kmalloc-192)       |   192 |  12233 |   2293.7 |
 | ima_iint_cache (kmem cache)          |   112 |  12232 |   1337.9 |
 | template field data (kmalloc)        |   ~48 |  24466 |   1146.8 |
 | ima_queue_entry (kmalloc-64)         |    64 |  12233 |    764.6 |
 | ima_template_entry (kmalloc-64)      |    64 |  12233 |    764.6 |
 | file digest (kmalloc-64)             |    64 |  12232 |    764.5 |
 | hash table, policy, other            |       |        |      8.8 |
 +--------------------------------------+-------+--------+----------+
 | Total                                |       |        |   7080.8 |
 +--------------------------------------+-------+--------+----------+

The count refers to 12233 measurements and 12232 files (1 measurement is
for the boot aggregate).

The memory usage by IMA with the Integrity Digest cache can be seen in the
following table.

::

 +--------------------------------------+-------+--------+----------+
 | Object (allocation)                  |  Size |  Count |      KiB |
 +--------------------------------------+-------+--------+----------+
 | ima_iint_cache (kmem cache)          |   112 |  12535 |   1371.0 |
 | file digest (kmalloc-64)             |    64 |  12535 |    783.4 |
 | PCR bank digests (kmalloc-192)       |   192 |    304 |     57.0 |
 | template field data (kmalloc)        |   ~64 |    608 |     38.0 |
 | ima_queue_entry (kmalloc-64)         |    64 |    304 |     19.0 |
 | ima_template_entry (kmalloc-64)      |    64 |    304 |     19.0 |
 | hash table, policy, other            |       |        |      9.3 |
 +--------------------------------------+-------+--------+----------+
 | Total                                |       |        |   2296.7 |
 +--------------------------------------+-------+--------+----------+

In this case the memory occupation is less due to having less measurements
(304 instead of 12233), while the memory usage for the inode integrity
metadata remains almost the same (plus the digest lists). The mismatch of
the template field data size can be justified with the longer path of the
digest lists compared to the path of the files to verify.

The memory usage of the Integrity Digest Cache without prefetching can be
seen in the following table.

::

 +--------------------------------------+-------+--------+----------+
 | Object (allocation)                  |  Size |  Count |      KiB |
 +--------------------------------------+-------+--------+----------+
 | digest_cache_mark (kmem cache)       |   128 |  12536 |   1567.0 |
 | digest_cache_entry (kmalloc-64)      |    64 |  20000 |   1250.0 |
 | digest_cache_result (kmalloc-32)     |    32 |  12232 |    382.3 |
 | digest_cache (kmalloc-128)           |   128 |    306 |     38.2 |
 | digest_cache_verif (kmalloc-64)      |    64 |    303 |     18.9 |
 | digest_cache_htable (kmalloc-64)     |    64 |    303 |     18.9 |
 | hash table slots (kmalloc)           |   ~29 |    303 |      8.5 |
 | verification data (kmalloc-8)        |     8 |    303 |      2.4 |
 +--------------------------------------+-------+--------+----------+
 | Total                                |       |        |   3286.2 |
 +--------------------------------------+-------+--------+----------+

Most of the memory is allocated for the inode marks (both digest lists and
files to verify), and for the digests stored in the digest caches. The
numbers don't exactly match for digest_cache due to the deferred free via
RCU.

The memory usage of the Integrity Digest cache with prefetching can be seen
in the following table:

::

 +--------------------------------------+-------+--------+----------+
 | Object (allocation)                  |  Size |  Count |      KiB |
 +--------------------------------------+-------+--------+----------+
 | digest_cache_mark (kmem cache)       |   128 |  12536 |   1567.0 |
 | digest_cache_entry (kmalloc-64)      |    64 |  20000 |   1250.0 |
 | digest_cache_entry_dir (kmalloc-32)  |    32 |  20000 |    625.0 |
 | digest_cache_result (kmalloc-32)     |    32 |  12232 |    382.3 |
 | directory hash table slots           |  128K |      1 |    128.0 |
 | digest_cache (kmalloc-128)           |   128 |    310 |     38.8 |
 | digest_cache_verif (kmalloc-64)      |    64 |    303 |     18.9 |
 | digest_cache_htable (kmalloc-64)     |    64 |    303 |     18.9 |
 | digest_cache_dir_entry (kmalloc-64)  |    64 |    303 |     18.9 |
 | hash table slots (kmalloc)           |   ~29 |    303 |      8.5 |
 | verification data (kmalloc-8)        |     8 |    303 |      2.4 |
 +--------------------------------------+-------+--------+----------+
 | Total                                |       |        |   4058.7 |
 +--------------------------------------+-------+--------+----------+

The difference is digest_cache_entry_dir, for indexing the directory
entries digest caches in the directory digest cache, the directory digest
cache hash table itself, and the directory entries stored in
digest_cache_dir_entry.


Parallel
--------

This test was performed reading files in parallel, not waiting for the
current read to terminate.

::

                      +-------+-----------------------+------------------+
                      | meas. | time no/p/vTPM (sec.) | IMA + cache (KiB)|
 +--------------------+-------+-----------------------+------------------+
 | no cache           | 12233 | 11.52 / 79.52 / 21.01 | 7080.8 + 0       |
 +--------------------+-------+-----------------------+------------------+
 | cache, no prefetch |   304 | 11.62 / 12.32 / 11.63 | 2296.7 + 3286.2  |
 +--------------------+-------+-----------------------+------------------+
 | cache, prefetch    |   304 | 11.70 / 13.68 / 12.01 | 2296.7 + 4058.7  |
 +--------------------+-------+-----------------------+------------------+

With parallel access, the Integrity Digest Cache overhead in terms of pure
performance compared to IMA alone is 0.9% and 1.6% respectively without and
with prefetching.

The performance gain with the physical TPM is respectively 84.5% and 82.8%
without and with prefetching. It decreases with the emulated TPM
respectively to 44.6% and 42.8%.

The memory numbers remain the same as for sequential access.


IMA appraisal results
=====================

Sequential
----------

This test was performed reading files sequentially, and waiting for the
current read to terminate before beginning a new one.

::

                      +--------+-----------------------+------------------+
                      | sigs.  | time RSA/ECDSA (sec.) | IMA + cache (KiB)|
 +--------------------+--------+-----------------------+------------------+
 | no cache           | 12232  | 31.59 / 86.53         | 2111.5           |
 +--------------------+--------+-----------------------+------------------+
 | cache, no prefetch | 303    | 23.00 / 24.57         | 2164.1 + 3286.2  |
 +--------------------+--------+-----------------------+------------------+
 | cache, prefetch    | 303    | 22.97 / 24.57         | 2164.1 + 4058.7  |
 +--------------------+--------+-----------------------+------------------+

This test shows the performance difference for appraising 12232 files, with
an RSA signature or an ECDSA signature (used in Fedora distros).

The performance gain of using the Integrity Digest Cache is respectively
27.2% and 27.3% without and with prefetching with RSA signatures and 71.6%
in both cases with ECDSA signatures. Prefetching does not introduce further
overhead.

Due to not storing measurements, the memory usage increases with the
Integrity Digest Cache.

First, the memory usage by IMA alone by object is the following.

::

 +--------------------------------------+-------+--------+----------+
 | Object (allocation)                  |  Size |  Count |      KiB |
 +--------------------------------------+-------+--------+----------+
 | ima_iint_cache (kmem cache)          |   112 |  12232 |   1337.9 |
 | file digest (kmalloc-64)             |    64 |  12232 |    764.5 |
 | boot_aggregate measurement           |       |      1 |      0.4 |
 | hash table, policy, other            |       |        |      8.8 |
 +--------------------------------------+-------+--------+----------+
 | Total                                |       |        |   2111.5 |
 +--------------------------------------+-------+--------+----------+

All the measurement-related allocations disappeared (except for the boot
aggregate). The bulk of the allocation consists of the integrity inode
metadata and the file digest (separately allocated). If the kernel wasn't
built with Integrity Digest Cache support, the memory occupation would
have been 1920.5 KiB instead of 2111.5 KiB.

The memory usage of IMA with the Integrity Digest Cache is the following.

::

 +--------------------------------------+-------+--------+----------+
 | Object (allocation)                  |  Size |  Count |      KiB |
 +--------------------------------------+-------+--------+----------+
 | ima_iint_cache (kmem cache)          |   112 |  12535 |   1371.0 |
 | file digest (kmalloc-64)             |    64 |  12535 |    783.4 |
 | boot_aggregate measurement           |       |      1 |      0.4 |
 | hash table, policy, other            |       |        |      9.3 |
 +--------------------------------------+-------+--------+----------+
 | Total                                |       |        |   2164.1 |
 +--------------------------------------+-------+--------+----------+

Here, the increased number is due to appraising both the files to verify
and the digest lists (12232 + 303). The Integrity Digest Cache numbers are
omitted since they are the same as for measurement.

The memory occupation overhead of IMA with the Integrity Digest Cache
compared to IMA alone is respectively 158% and 195% without and with
prefetch. Prefetching would not be needed for appraisal alone (only if
combined with measurement).


Parallel
--------

This test was performed reading files in parallel, not waiting for the
current read to terminate.

::

                      +--------+-----------------------+------------------+
                      | sigs.  | time RSA/ECDSA (sec.) | IMA + cache (KiB)|
 +--------------------+--------+-----------------------+------------------+
 | no cache           | 12232  | 13.35 / 25.26         | 2111.5           |
 +--------------------+--------+-----------------------+------------------+
 | cache, no prefetch | 303    | 12.66 / 13.06         | 2164.1 + 3286.2  |
 +--------------------+--------+-----------------------+------------------+
 | cache, prefetch    | 303    | 12.93 / 14.03         | 2164.1 + 4058.7  |
 +--------------------+--------+-----------------------+------------------+

The difference is less marked when performing the read in parallel. It is
respectively 5.2% and 3.1% for RSA without and with prefetching, and
48.3% and 44.5% for ECDSA.
