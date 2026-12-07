.. SPDX-License-Identifier: GPL-2.0 OR MIT

============
Introduction
============

Integrity detection and protection has long been a desirable feature, to
reach a large user base and mitigate the risk of flaws in the software
and attacks. However, excessive overhead or cumbersome lifecycle management
hinder their application in a wider audience.

For example, IMA-Measure introduces a noticeable overhead (up to 10x slower
in a microbenchmark with ftrace) with a physical TPM as trust anchor on
frequently used system calls, like open() or mmap(). Integrity measurements
done on a concurrent system are also unsuitable for TPM object sealing.

IMA-Appraisal currently requires individual files to be signed (with a
separate CA on Fedora), introducing computational and storage overhead on
the software vendor side and the user side for the signature management.

IPE can do access control based on a set of fsverity digests, which need to
be specified one by one in the policy. As they already mention in the
documentation, this approach is unsuitable for general-purpose systems. A
similar problem is faced when developing BPF LSM programs where they need
to take the reference values from a source.

The real problem is not the lack of reporting/enforcement mechanisms but
more the availability of the reference values the security decisions are
based on. Reference values do exist (e.g., the signed file checksums in the
packages), but reporting/enforcement mechanisms cannot make use of them due
to format incompatibility.

The Integrity Digest Cache bridges the gap between the two worlds by
providing to the reporting/enforcement mechanisms a simple API to query a
digest extracted from a software vendor-provided source and to verify its
trust, and by abstracting from them the work necessary to extract the
digests from the sources.

It does so by creating on demand a set of objects, called digest caches,
containing the digests parsed from a generic source (digest list) and
their integrity evaluation by third parties, and by leveraging fsnotify to
attach the digest caches to the inode the digests were extracted from and
to the queried inodes, and to notify its users about digest lists changes,
so that they can revalidate their security decision.

The Integrity Digest Cache is also able to coordinate the digest queries
and read the digest lists in a deterministic and sequential fashion, so
that TPM PCRs can be also extended deterministically and can be used for
sealing policies.

The Integrity Digest Cache brings significant performance improvements to
IMA: up to 75.8% and 84.5% for measurement respectively in sequential and
parallel file reads; up to 71.6% and 48.3% for appraisal respectively in
sequential and parallel file reads.

It also significantly simplifies the development of IPE and BPF LSM
policies, which now can be written with package-granularity rather than
file granularity.
