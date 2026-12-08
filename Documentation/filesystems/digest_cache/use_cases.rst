.. SPDX-License-Identifier: GPL-2.0 OR MIT

=========
Use Cases
=========

IMA
===

Shorter and predictable measurement list
----------------------------------------

The goal is to transform the following measurement list:

::

 10 91f3..a2c4 ima-ng sha256:0d5e..91aa boot_aggregate
 10 e2a9..47f1 ima-ng sha256:5b7c..d903 /usr/bin/file_17
 10 7c1e..0b3d ima-ng sha256:a4f1..6e20 /usr/bin/file_3
 10 5a17..e09c ima-ng sha256:8e42..b1f6 /usr/bin/file_82
 10 3f08..c5e2 ima-ng sha256:91de..2a47 /usr/bin/file_41
 ...
 10 d9c2..3b70 ima-ng sha256:47a0..c8d1 /usr/bin/file_100
 ...
 10 b6d4..19a8 ima-ng sha256:c03f..7e15 /usr/bin/file_66
 10 0e6b..9d24 ima-ng sha256:f2c9..5a83 /usr/bin/file_8


into:

::

 10 91f3..a2c4 ima-ng sha256:0d5e..91aa boot_aggregate
 10 2c7b..f514 ima-ng sha256:6f93..0ad2 /etc/digest_lists/0-tlv-files_0_49
 10 a80e..71c9 ima-ng sha256:13bd..e4f8 /etc/digest_lists/1-tlv-files_50_99
 12 d9c2..3b70 ima-ng sha256:47a0..c8d1 /usr/bin/file_100

In the first list, the file measurement order is unpredictable if services
or applications are executed in parallel. In the second list, the
measurements will always appear in the same order regardless of the
execution order (if the prefetching feature is enabled). Since file_100 is
unknown, it appears in both measurement lists (it should not normally
happen).

The PCRs remain deterministic all the time (unless there are unknown
files), and the TPM overhead is much lower. However, the limitations are
that whether or not the individual files are accessed and in which sequence
is unknown. And, if another digest list is measured, the PCR will change.

IMA-Measure can use the Integrity Digest Cache at the following conditions:

- the digest_cache=data modifier must be added to the rules matching the
  files to be queried;
- Rules with digest_cache=data must have non-overlapping PCRs with those
  that don't, all the time;
- the digest list queried must always be measured before being queried.

Digest lists can be measured with the new hook DIGEST_LIST_CHECK.

A policy example is the following:

::

 measure func=DIGEST_LIST_CHECK
 measure func=BPRM_CHECK mask=MAY_EXEC digest_cache=data pcr=12
 measure func=MMAP_CHECK mask=MAY_EXEC digest_cache=data pcr=12

Remote verifiers must expand the received measurements with as many
measurements as the file digests from measured digest lists, repeated for
each PCR assigned to the Integrity Digest Cache.


Appraisal with digest lists
---------------------------

Digest lists can be used as an alternative appraisal method, in addition to
digest+HMAC and file and module-style appended signatures.

The benefit of doing that is the ability to reuse the already signed file
checksums embedded in the package headers or other sources, instead of
applying a file signature to every file.

That means for example that any Linux distribution with signed RPMs (DEBs
are currently not supported) can enable IMA appraisal (for now preferably
with an execution policy, to exclude mutable files) without requiring
anything from the Linux distribution vendor.

File signatures are currently shipped with Fedora/RHEL distributions, but
that requires a separate CA for signing, causes slower package build,
increased package size at the software vendor side, increased storage
occupation and computational overhead at user side.

Appraising a file with the Integrity Digest Cache means appraising the
digest list with one of the existing methods, and querying the calculated
digest of a file in it. The properties verified on the digest list are
transferred to the files whose digest is found in that digest list. If a
digest list is signed, also the files with a matching digest are considered
as signed and can fulfill the IMA signature requirement.

Only if the IMA policy requires a signature, these files are also marked as
immutable (opening them for write is denied in appraisal enforcing mode),
so that mutable files from a signed package can still be modified with less
restrictive policies.

IMA-Appraise can use the Integrity Digest Cache at the following
conditions:

- The digest list must be appraised in order to be queried;
- No other appraisal methods should be available (e.g., no file signature,
  no module-style appended signature).

New files are not queried and files without a valid security.evm cannot be
appraised yet if EVM is enabled.

An appraisal policy example is:

::

 appraise func=DIGEST_LIST_CHECK appraise_type=imasig|modsig
 appraise func=BPRM_CHECK mask=MAY_EXEC appraise_type=imasig digest_cache=data
 appraise func=MMAP_CHECK mask=MAY_EXEC appraise_type=imasig digest_cache=data

The policy appraises all the binaries and shared libraries, requiring a
file signature. That requirement must be fulfilled by the digest lists.

In RPM-based Linux distributions, the digest list is the content of the
RPMTAG_IMMUTABLE section, and the signature comes from the RPMTAG_RSAHEADER
section. The signature can be provided in form of a module-style appended
signature, so that appraisal can be enabled also from the initial ram disk.

To make this work, the kernel must provide support for PGP keys and
signatures for which there was skepticism in the past. But the main idea
of the parser is just to be able to locate and extract the crypto material
rather than implementing all the nuances of the spec.

In addition, given the requirement that the RPM parser should not be in
the kernel despite being minimal (200 LOC) and being verified, the
Integrity Digest Cache supports external parsers, so that it can be loaded
through a kernel module.

The Integrity Digest Cache concept of appraising with coarser granularity
should remain valid even without the RPM dependencies being upstreamed.


IPE
===

IPE is more focused on verifying immutable properties of the system, and
as such unlike IMA it does not calculate file digests, but instead verifies
for example the fsverity digest of a file and relies on fsverity for
ensuring that the property remains valid all the time.

The main problem of using fsverity with IPE is that it requires the
fsverity digests to be expressed one by one.

::

 policy_name=Allow_known_files policy_version=0.0.1
 DEFAULT action=ALLOW
 DEFAULT op=EXECUTE action=DENY

 op=EXECUTE fsverity_digest=sha256:9c41..e07a action=ALLOW
 op=EXECUTE fsverity_digest=sha256:3b8f..1d52 action=ALLOW
 op=EXECUTE fsverity_digest=sha256:e6d0..84c9 action=ALLOW
 ...
 op=EXECUTE fsverity_digest=sha256:57a2..c3fe action=ALLOW
 op=EXECUTE fsverity_digest=sha256:d14b..6a08 action=ALLOW

IPE has been modified to work with the Integrity Digest Cache, and two
approaches are offered.

The first approach is to use IPE to control what digest lists can be
allowed and not further restrict which digest lists should be used for the
query, once allowed.

::

 policy_name=Allow_Trusted_Digest_Lists policy_version=0.0.1
 DEFAULT action=ALLOW

 DEFAULT op=DIGEST_LIST action=DENY
 op=DIGEST_LIST fsverity_signature=TRUE action=ALLOW

 DEFAULT op=EXECUTE action=DENY
 op=EXECUTE dig_cache_fsverity_digest=ANY action=ALLOW

IPE now has the op=DIGEST_LIST operation to evaluate the digest lists, and
introduced the dig_cache_fsverity_digest= property for the other operations
with ANY as value to explicitly allow the usage of the Integrity Digest
Cache.

The second approach, more restrictive, is to specify an individual fsverity
digest for the digest list for the existing operations, without using
op=DIGEST_LIST.

::

 policy_name=Allow_Selected_Digest_Lists policy_version=0.0.1
 DEFAULT action=ALLOW

 DEFAULT op=EXECUTE action=DENY
 op=EXECUTE dig_cache_fsverity_digest=sha256:b7e2..41c9 action=ALLOW
 op=EXECUTE dig_cache_fsverity_digest=sha256:5d0a..e836 action=ALLOW


The second approach can also be used to require fsverity built-in signed
digest lists at operation level:

::

 policy_name=Allow_Signed_Digest_Lists policy_version=0.0.1
 DEFAULT action=ALLOW

 DEFAULT op=EXECUTE action=DENY
 op=EXECUTE dig_cache_fsverity_signature=TRUE action=ALLOW


BPF LSM
=======

With BPF LSM, it is possible to write simple modules to restrict access to
files based on their integrity. BPF LSM for example offers the following
helpers/kfuncs:

- bpf_ima_file_hash: calculates the file content digest;
- bpf_get_fsverity_digest: get the fsverity digest of a file.

A BPF LSM module could restrict access based on a set of reference digests,
provided that it has a set of reference digests. The Integrity Digest Cache
can be the source of those digests.

Here is an example of a minimal BPF LSM module using the Integrity Digest
Cache:

.. code-block:: c

	/* Declarations omitted. */

	/* Integrity Provider: evaluate the digest list being read. */
	SEC("lsm.s/kernel_post_read_file")
	int BPF_PROG(digest_cache_provider, struct file *file, char *buf, loff_t size,
		enum kernel_read_file_id id, int ret)
	{
		u8 mask = 1 << BPF_DIGEST_CACHE_APPRAISED;

		if (ret || id != READING_DIGEST_LIST)
			return 0;

		/*
		 * Evaluate buf here, e.g. with
		 * bpf_verify_pkcs7_signature().
		 */

		bpf_digest_cache_verif_set(file, BPF_VERIF_ID, &mask,
					   sizeof(mask));
		return 0;
	}

	/* Integrity User: execute only files in a trusted digest list. */
	SEC("lsm.s/bprm_check_security")
	int BPF_PROG(digest_cache_exec, struct linux_binprm *bprm)
	{
		u8 buf[VERITY_BUF_SIZE];
		struct fsverity_digest *vd = (void *)buf;
		enum hash_algo algo = HASH_ALGO_SHA256;
		u32 digest_size = SHA256_DIGEST_SIZE;
		struct file *file = bprm->file;
		struct bpf_dynptr dptr;
		struct map_buffer *v;
		u8 mask = 0;
		u64 serial;

		v = bpf_inode_storage_get(&verity_bufs, file->f_inode, NULL,
					BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!v)
			return -EPERM;

		bpf_dynptr_from_mem(v->verity_buf, sizeof(v->verity_buf), 0,
				    &dptr);
		if (bpf_get_fsverity_digest(file, &dptr) < 0)
			return -EPERM;

		__builtin_memcpy(buf, v->verity_buf, sizeof(buf));

		if (vd->digest_algorithm == FS_VERITY_HASH_ALG_SHA512) {
			algo = HASH_ALGO_SHA512;
			digest_size = SHA512_DIGEST_SIZE;
		} else if (vd->digest_algorithm != FS_VERITY_HASH_ALG_SHA256) {
			return -EPERM;
		}

		serial = bpf_digest_cache_lookup_digest(file, vd->digest,
						digest_size, algo,
						DIGEST_CACHE_TYPE_FSVERITY);
		if (!serial)
			return -EPERM;

		if (bpf_digest_cache_verif_read(serial, VERIF_ID, &mask,
						sizeof(mask), 0) != sizeof(mask)
		    || !(mask & (1 << VERIF_APPRAISED_BIT)))
			return -EPERM;

		return 0;
	}


The first program (requires kernel_post_read_file to be added to the list
of sleepable hooks), evaluates the digest lists to be queried by the
second program, as soon as they are read by the kernel.

The second program simply fetches the fsverity digest of the file being
executed, and searches it among the verified digest lists. If the digest is
not found or the digest list is not trusted, access to the file is denied.


Kernel modules (not implemented)
================================

Another possible usage of the Integrity Digest Cache is for verifying
kernel modules. A similar concept has already been proposed by Thomas
Weißschuh with his "module: Introduce hash-based integrity checking" patch
set.

A digest list can be generated during kernel build for the chosen kernel
modules, and embedded in the kernel image. The Integrity Digest Cache
would create a digest cache from the embedded digest list, which would
be queried by the kernel module infrastructure to allow/deny loading of the
kernel modules.


AppArmor (not implemented)
==========================

Another possible usage of the Integrity Digest Cache is for selecting the
right AppArmor profile to enforce. This also is related to Matthew
Garrett's presentation "Tying EVM into LSM policy" at LSS EU 2018.

Currently, the profile selection is based on the path of the file being
accessed, which would not work well if the file has been moved somewhere
else.

A possible idea would be to use the digest cache to do a reverse lookup
from the file digest to the full path, so that the profile selection is
based on information generated by the software vendor rather than on the
current file location.

If the query result is positive, i.e., the path for a given digest is
found, the corresponding AppArmor profile is applied to the file.
Otherwise, if the query is negative, AppArmor might apply a more
restrictive profile than it would have given to the legitimate application.
