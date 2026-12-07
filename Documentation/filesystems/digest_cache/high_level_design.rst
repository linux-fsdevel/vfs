.. SPDX-License-Identifier: GPL-2.0 OR MIT

=================
High Level Design
=================

Functionality
=============

The Integrity Digest Cache offers the following functionality:

1. *Digest lookup*: it allows the existing kernel components to evaluate
a file to verify by querying its calculated digest among reference digest
values extracted from a source called digest list. It extracts the
reference digest values from any supported format, and store them in their
in-memory representation, called digest cache. It then allows the existing
integrity components to perform a digest query on the digest cache.

::

                   +-------------+   +-------------+   +-------------+
                   |     RPM     |   |     DEB     |   |   Flatpak   |
                   | digest list |   | digest list |   | digest list |
                   +-------------+   +-------------+   +-------------+
                          |                 |                 |
                          v                 v                 v
 +------------+    +-------------------------------------------------+
 |  Existing  |    |                                                 |
 |   Kernel   |<-->|              Integrity Digest Cache             |
 | Components |    |                                                 |
 +------------+    +-------------------------------------------------+
                          |                 |                 |
                          v                 v                 v
                   +-------------+   +-------------+   +-------------+
                   |    Digest   |   |    Digest   |   |    Digest   |
                   |    cache    |   |    cache    |   |    cache    |
                   +-------------+   +-------------+   +-------------+


2. *Verification data storage and retrieval*: doing a digest lookup is not
enough to rely on it for reporting/access control. The existing kernel
components need also to know whether the digest list the digest is searched
into can be trusted (i.e., its integrity was evaluated).

The Integrity Digest Cache allows the existing kernel components to store
in the digest cache the integrity evaluation of the digest list the digest
cache was created from, so that it can be obtained back by the same or
other components at the time of the digest lookup.


3. *Digest list monitoring*: the digest lists are usually not immutable and
can be freely modified, deleted and renamed by users with adequate
permissions. If that happens, any evaluation done by the existing kernel
components on the modified digest list should be invalidated. If a write
occurs in a digest list, the corresponding digest cache created from that
digest list is marked as reset, forcing the existing kernel components to
evaluate the file to verify again. For this to work, the digest lists and
their directory must reside on a filesystem where all modifications can be
seen locally (by the VFS).


4. *Prefetching*: IMA cannot produce per-se a deterministic measurement
list due to how files are accessed across the boot sessions. Measuring the
digest lists instead of the individual files if their digest is found in
them only partially solved the problem.

If two files belong to the same digest list and their order of access is
swapped at the next boot, the digest lists appear in the measurements list
in the same order. If instead two files belong to different digest list, a
swapped file access order results also in swapped digest list measurements.

The Integrity Digest Cache solves this problem with the prefetching
feature. Instead of directly reading the requested digest list, the
Integrity Digest Cache sequentially reads all the digest lists as they
appear in the directory until the desired one is found. The measurement
order will be equal to directory order, regardless of the boot sequence.


Workflow
========

The figure below depicts the Integrity Digest Cache workflow::

 File to verify            Digest cache
        :                        :
        :         1.             :
        :         5.             :
        v         6.             v
 +------------+   9.   +------------------+           4.
 | Integrity  |------>>| Integrity Digest |<<---------------------+
 |    User    |        |      Cache       |                       |
 +------------+        +------------------+                       |
                               ^   |                              |
                           8.  ^   v   2.                         |
                               |   v                              |
 +------------+      7.      +-------+         3.          +------------+
 |   Other    |------------>>|  VFS  |------------------->>| Integrity  |
 | Components |              +-------+                     |  Provider  |
 +------------+                  ^                         +------------+
                                 :
                                 v
                            Digest list

Legend:

- -->>  external component interaction (vertically: stacked v or ^)
-  :    data exchange


The actor/resources are:

- *File to verify (R)*: it represents a file whose integrity is verified
  with the Integrity Digest Cache; it might have a label indicating which
  digest list to use for the verification;

- *Integrity User (A)*: it represents an existing integrity component
  (e.g., IMA) willing to verify a file with the Integrity Digest Cache;
  verification consists in looking up a digest among a set of reference
  values and ensuring that the reference values are taken from an
  integrity-verified source;

- *Integrity Digest Cache (A)*: it represents the component performing the
  digest lookup and providing the evidence about the integrity of reference
  values;

- *Digest lists (R)*: it represents the archives containing the digests to
  be looked up (e.g., reference digest values collected from authentic
  software packages); digest lists can be for example the file checksums in
  software packages or image manifests;

- *Integrity Provider (A)*: it represents an existing integrity component
  verifying the integrity of the digest list; the Integrity Provider and
  Integrity User can be implemented by the same component, for example IMA;
  there can also be multiple dedicated Integrity Providers making their
  independent evaluation of the digest list;

- *Digest cache (R)*: it is an in-memory data structure containing digests
  extracted from a digest list and the result of the integrity evaluation
  (the verification data) by the Integrity Providers;

- *Other components (A)*: they are the components in the OS that
  modify/delete the digest lists;

- *VFS (A)*: it reads the digest lists, notifies the Integrity Providers
  about the read of the digest lists by the Integrity Digest Cache, and
  notify the Integrity Digest Cache about the modifications/deletion of the
  digest lists by the Other Components;

- *System Administrator (A)*: can change the location digest lists are read
  from, and add support for new digest list formats;

- *Tester (A)*: can submit debugging commands to test the Integrity Digest
  Cache functionality.


The system workflow with the introduced actors and resources is the
following:

1. *Get digest cache*: the Integrity User requests the Integrity Digest
   Cache to provide a digest cache to lookup the calculated digest of file
   to verify;

2. *Read digest list*: the Integrity Digest Cache starts to read the digest
   list;

3. *Evaluate digest list*: after reading the digest list, and before
   returning its content to the Integrity Digest Cache, the VFS passes the
   digest list (through the LSM infrastructure) to the Integrity Providers,
   which evaluate the integrity of the digest list according to their
   policy (measurement and/or appraisal);

4. *Set verification data in digest cache*: the Integrity Providers attach
   to the digest cache the result of their evaluation (stored in the digest
   cache as verification data);

5. *Lookup digest*: the Integrity User then looks up the digest of file
   with the Integrity Digest Cache, and the latter returns a digest cache
   if the digest is found;

6. *Evaluate verification data*: the Integrity User checks the verification
   data in the returned digest cache and verifies that it meets its
   requirements (i.e., the digest list has been measured and/or appraised);

7. *Modify/delete digest list*: at any point in time, the Other Components
   can modify/delete the digest list the digest cache was created from;

8. *Notify digest list change*: the VFS notifies the Integrity Digest Cache
   about the digest list changes so that it can reset the digest cache;

9. *Re-check digest cache*: if the Integrity User cached the file to verify
   evaluation result, it re-evaluates that result for every file to verify
   access; if the Integrity Digest Cache reports that the digest cache used
   for the lookup has been reset, the Integrity User repeats the entire
   workflow.

For simplicity, the workflow starts when the Integrity User interacts with
the Integrity Digest Cache for verifying file to verify. In reality, the
Integrity User is also notified by the LSM infrastructure about the access
of file to verify by another system entity, and evaluates that file upon
that event.


Internal architecture
=====================

The Integrity Digest Cache internal architecture is depicted in the figure
below.

::

                                         Digest cache
                                               ^
                                               :
               +-------------------------------:---------------+
               | Integrity Digest Cache        :               |
               |                               :               |
               |              +------------+   :               |
          +----------------->>|Verification|<<---------------------+
 File to  |    |              |   Module   |   :               |   |
 verify   |    |              +------------+   :               |   |
    :     |    |                     |         :               |   |
    v     |    |                     v         :               |   |
 +----------+  | +---------+  +------------------+             |   |
 |Integrity |-->>|  Lookup |->|    Management    |-----+       |   |
 |   User   |  | |  Module |  |      Module      |     |       |   |
 +----------+  | +---------+  +------------------+     |       |   |
               |      ^              ^                 |       |   |
               |      v              |                 |       |   |
               | +---------+         |                 |       |   |
               | |  Result |<--------|                 |       |   |
               | |  Module |         |                 |       |   |
               | +---------+         |                 |       |   |
               |                     |                 v       |   |
               | +---------+  +------------+  +--------------+ |   |
               | |Debugging|  |Modification|  |Initialization| |   |
               | |  Module |  |   Module   |  |    Module    | |   |
               | +---------+  +------------+  +--------------+ |   |
               |                     ^                |        |   |
               |                     ^                |        |   |
               +---------------------|----------------v--------+   |
                                     |                v            |
 +----------+                 +-------------------------+    +----------+
 |  Other   |--------------->>|           VFS           |-->>|Integrity |
 |Components|                 |                         |    | Provider |
 +----------+                 +-------------------------+    +----------+
                                           ^
                                           :
                                           v
                                      Digest list

Legend:

- -->>  external interaction (vertically: stacked v or ^)
- --->  internal component interaction
-  :    data exchange

The included modules are:

- *Digest Cache Management module*: it retrieves/stores the digest caches
  from/to the VFS;

- *Digest Cache Initialization module*: it initializes a new digest cache
  from a digest list or a directory;

- *Digest Cache Lookup module*: it retrieves the digests from the digest
  cache;

- *Digest Cache Verification module*: it receives the verification data
  information from the Integrity Providers and gives them back to the
  Integrity Users;

- *Digest Cache Modification module*: it handles the notifications about
  digest lists changes, resets the digest cache and invalidates the digest
  lookup results;

- *Digest Cache Result module*: stores the result of digest lookup by the
  Integrity Users, for later revalidation;

- *Digest Cache Debugging module*: it exposes an interface for user space
  processes to send commands to the Integrity Digest Cache.


Management Module
-----------------

The Digest Cache Management module provides a digest cache to the
Lookup/Verification/Modification/Result modules from a file to verify, a
digest list or a digest cache serial.

Digest cache retrieval
~~~~~~~~~~~~~~~~~~~~~~

The process of retrieving a digest cache is depicted in the figure below.

::

                                +----------------+
                                | Initialization |
                                |     Module     |
                                +----------------+
                                         ^
                                         |  Digest list OR directory,
                                         |  Digest cache
                 Digest list             |
                 OR             +----------------+
                 File to verify |   Management   |
 +-------------+ OR             |     Module     |
 |   Lookup/   | Serial         |                |  Digest list   +-----+
 |Verification/|--------------->|Retrieve/create |-------------->>|     |
 |Modification/|                |  digest cache  |                | VFS |
 |    Result   |                |                |                |     |
 |    Module   |<---------------|                |<<--------------|     |
 +-------------+ Digest cache   | Default digest |  Digest cache  +-----+
                                | list location  |
                                +----------------+
                                         ^
                                         ^
                                         |
                                  +-------------+
                                  |    System   |
                                  |Administrator|
                                  +-------------+


The Digest Cache Lookup module passes the file to verify, the Digest Cache
Verification and Modification modules pass the digest list (or directory),
and the Digest Cache Verification and Result modules pass the digest cache
serial to the Digest Cache Management module. The latter is responsible to
determine the digest list to use for file to verify and to retrieve the
digest cache from the VFS.

The Digest Cache Management module is also responsible to create a new
digest cache, if requested, and to pass it to the Digest Cache
Initialization module for its initialization.


Digest list default location
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The Digest Cache Management module needs to know where to take the digest
list from, in case the file to verify is given as an input. It uses the
default digest list location and the file to verify label to find the
digest list. The lookup process is depicted in the figure below.

::

 File to verify ---> Default location: file ---> Digest list (DEB)
                              ^
                              ^
                              |                  Digest list directory
 File to verify ---> Default location: dir  ---> DEB  RPM  Flatpak
 label: RPM                   ^                        ^
    |                         ^                        |
    +-------------------------|------------------------+
                              |
                       +-------------+
                       |    System   |
                       |Administrator|
                       +-------------+

In the first case (top), the default digest list location is a file. In
this case, the same digest list is used to verify all files to verify. In
the second case (bottom), the default digest list location is a directory.
In this case, the digest list to use for file to verify is one in that
directory (specified as label in file to verify), or the directory itself.

The default digest list location is pre-defined at build-time, and can be
changed at run-time by the System Administrator. The file to verify label
can be added by the software package manager or by the software image
builder.


.. _digest_cache_lookup_models:

Digest list lookup models
~~~~~~~~~~~~~~~~~~~~~~~~~

If the default digest list location is a directory, the Digest Cache
Management module can retrieve the digest lists by using three models:
collaborative, collaborative with prefetching, and non-collaborative. They
are depicted in the figure below.

::

 Collaborative model

                                Directory/
 File to verify                 |
 label: DEB                     |-- DEB
                                |
 File to verify                 |
 label: RPM  ---file lookup-->  |-- RPM
                                |
 File to verify                 |
 label: Flatpak                 `-- Flatpak


 Collaborative with prefetching

                 +-dir lookup-> Directory/
 File to verify  |              |
 label: DEB      |              |-- DEB       <-- 1. file lookup
                 |              |                    label mismatch
 File to verify  |              |
 label: RPM   ---+              |-- RPM       <-- 2. file lookup
                                |                    label match
 File to verify                 |
 label: Flatpak                 `-- Flatpak


 Non-collaborative model

                 +-dir lookup-> Directory/
                 |              |
 File to verify  |              |-- DEB
                 |              |
                 |              |
 File to verify -+              |-- RPM
                                |
                                |
 File to verify                 `-- Flatpak

In the collaborative model, the file name of the digest list to use for the
query is specified as a label attached to the file to verify itself and is
relative to the current default digest list location.

Adding a label to every file seems more suitable in OSes where files are
installed through a package, and where storage space is not a concern.

This model gives the best performance, since the digest lookup is done on a
restricted number of digests, at the cost of an increased storage overhead
due to adding a label to every file.

In the collaborative with prefetching model, the digest list to use is
still determined from the file to verify label, but unlike the
collaborative model, that digest list is found through a sequential and
deterministic search in the digest list directory.

Non-matching digest lists are still read (prefetched) and a digest cache is
created from them, despite they are not used for the query, so that they
appear in the measurements list always in the same order regardless of
which file to verify is queried.

This model introduces some latency due to the necessity of reading the
digest lists before the designated one is found. The longer is the search
for the matching digest list, the longer is the latency. However, it is
necessary to solve the non-deterministic measurement list problem described
in the introduction.

In the non-collaborative model, the digest of file to verify is queried in
all the digest lists in the digest list directory, since the exact one to
query is not specified. Thus the digest lookup can be significantly slower
due to the necessity of processing many digest lists before the one that
actually contains the digest. Digests extracted from the queried digest
lists are cached in the directory, to make the next queries faster.

This model gives the best flexibility, since it does not require any file
label, and it does not introduce storage overhead. However it has lower
performance than the collaborative models, due to the sequential digest
search.

This model might be more appropriate for embedded OSes or for environments
(such as the initial ram disk) where it is not possible or impractical to
add a label for the files to verify.

Like the collaborative with prefetching model, this model also achieve the
goal of making the measurements list deterministic, since digest lists are
read sequentially and deterministically from the default digest list
location.


.. _digest_cache_types_refs:

Digest cache types and references
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Depending on the digest list lookup model adopted, the Digest Cache
Management module creates two different types of digest caches, the
in-memory representation of a digest list or directory. They are depicted
in the figure below.

::

 Digest list ---> File digest cache
                  |-- digests
                  `-- verif. data


 Directory/ -----------------------------> Directory digest cache
 |                                         |-- dir entries caches
 |                                         |   (indexed by file digests)
 |                                         `-- dir entries
 |                                               |  |  |
 |-- DEB       ---> File digest cache <----------+  |  |
 |                                                  |  |
 |                                                  |  |
 |-- RPM       ---> File digest cache <-------------+  |
 |                                                  |
 |                                                     |
 `-- Flatpak   ---> File digest cache <----------------+


The digest cache types are:

- *File digest cache*: it is created from a digest list and contains the
  digests extracted from it and the verification data with the evaluation
  result by the Integrity Providers on the digest list;

- *Directory digest cache*: it is created from the digest list directory
  and contains the file name of the directory entries found at creation
  time; these file names are used during digest lookup for retrieving the
  digest caches of the directory entries and searching the digest in them;
  the directory entries digest caches are also indexed by their digests to
  speed up the next queries.

Creating the digest caches every time a digest query needs to be performed
would incur a significant performance overhead. To avoid such situation,
the Digest Cache Management module stores a reference (maintained by the
VFS with fsnotify) of the already created digest cache in the digest list
and the digest list directory, as depicted in the figure below.

::

 Digest list --sref--> File digest cache
                       |-- digests
                       `-- verif. data


 Directory/ ------sref-----> Directory digest cache
 |                           |-- dir entries caches
 |                           |   (indexed by file digests)
 |                           `-- dir entries
 |
 |-- DEB     --sref--> File digest cache
 |
 |
 |-- RPM     --sref--> File digest cache
 |
 |
 `-- Flatpak --sref--> File digest cache


 --sref-->  Storage reference


At the first request, the Digest Cache Management module does not find a
reference in the digest list/digest list directory. It performs the digest
list lookup, as described in :ref:`digest_cache_lookup_models`, creates the
digest cache and sets a new reference in the digest list, or digest list
directory.

If there is another request for file to verify, the Digest Cache Management
module still needs to do the digest list lookup, but can return the storage
reference in the digest list or digest list directory.

Before returning a new or an existing reference, the Digest Cache
Management module still needs to initialize it before returning it to the
request module. In order to accomplish that, it passes the digest cache
reference to the Digest Cache Initialization module.

For the non-collaborative model, it is also important to be able to quickly
retrieve a digest cache from the corresponding directory entry. This can be
achieved with the directory reference, as depicted in the figure below.

::

 Directory/                            Directory digest cache
 |                                     |-- dir entries caches
 |                                     |   (indexed by file digests)
 |                                     `-- dir entries
 |                                          |  |  |
 |-- DEB         File digest cache <-dref---+  |  |
 |                                             |  |
 |                                             |  |
 |-- RPM         File digest cache <-dref------+  |
 |                                                |
 |                                                |
 `-- Flatpak     File digest cache <-dref---------+


 --dref-->  Directory reference


At the first lookup, the Digest Cache Management module scans the digest
list directory and creates a digest cache for each directory entry until
the queried digest is found, and connects the former to the latter with a
directory reference.

At the next lookups, the Digest Cache Management module can simply iterate
over the already created digest caches for each directory entry, unless the
directory entry digest cache is found by the digest (index). In the latter
case, no directory entries iteration takes place.

Regardless of the different reference types, a digest cache is an ephemeral
object, living as long as it is referenced. The figure below shows the case
of a reference and non-referenced digest cache.

::

 Directory digest cache
 |-- dir entries caches
 |   (indexed by file digests)
 `-- dir entries
           |
           | dref
           v
     Digest cache                      --ref-X-->  Digest cache (freed)
           ^                       Last reference released
           | sref
           |
    Digest list (DEB)


In the left side, there are active references to the digest cache, and the
digest cache remains allocated in memory. The indexed directory entries
remain valid because of the directory references held by the directory
digest cache.

In the right side, when the last reference is released, the digest cache is
automatically freed. In this way, it is possible to obtain back the memory
of the digest caches that are not used anymore.

The digest lists and the digest list directory are the only holders of
references. However, the Integrity User and the Result module also need to
use the digest caches respectively to obtain verification data and for
revalidating a lookup result.

To let them use a digest cache, a third reference type has been introduced,
called temporary reference (tref), to be taken only for the time of the
operation. A digest cache can be referred to from its serial number, which
is monotonic and can never be reused (zero is reserved for no digest
cache).

The temporary reference is acquired as depicted in the figure below.

::

                            Serials mapping table
                            #1  ------->  Digest cache (serial #1)
 #2  ---------tref------->  #2  ------->  Digest cache (serial #2)
     Grab ref if refs > 0   #3  ------->  Digest cache (serial #3)
                            #4
                            ...
                            #N  ---X--->  Digest cache (freed)

First, a serial mapping table maintains the association between a digest
cache and its serial. Entries are added when digest caches are created, and
removed when digest caches are freed (there are no more references to it).

A temporary reference is acquired from the serial if the number of digest
cache references did not become zero, which guarantees that the digest
cache cannot be freed even if both holders disappear.


.. _digest_cache_init:

Initialization module
---------------------

The Digest Cache Initialization module is depicted in the figure below.

::

                 +------------+
                 | Management |
                 |   Module   |
                 +------------+
                        |  Digest list OR directory,
                        |  Digest cache
                        v
 +----------------------------------------------+
 | Initialization Module                        |
 |                                              |
 | Case dir: populate dir digest cache          |  Digest list
 |                                              |  OR directory  +-----+
 |   Directory digest cache <--- Dir entries    |-------------->>|     |
 |   `-- dir entries                            |                | VFS |
 |                                              |<<--------------|     |
 |                                              |  Digest list   +-----+
 | Case file: populate file digest cache        |  content OR
 |                                              |  dir entries
 |   File digest cache                          |
 |   `-- digests                                |
 |           ^                                  |
 |           |                                  |
 |   +-----------------------+                  |
 |   |    Parser Framework   |                  |
 |   |      +---+ +---+      |                  |
 |   |      |tlv| |...|      | <--- Digest list |
 |   |      +---+ +---+      |      content     |
 |   +-----------------------+                  |
 |                                              |
 +----------------------------------------------+

The Digest Cache Management module passes the just created digest cache,
and the digest list or directory the digest cache was created from to the
Digest Cache Initialization module. The latter requests the VFS to read
the digest list content or the directory entries file name.

If the Digest Cache Management module passed a directory, the Digest Cache
Initialization module populates the directory digest cache with the
directory entries file name. Otherwise, it invokes the Parser Framework to
interpret the digest list format, to extract the digests and to add them to
the file digest cache.

Opening a digest list might cause the Integrity Digest Cache to be
recursively invoked. This situation is depicted in the figure below.

::

 +-----------+    File to verify     +-----------+
 | Integrity |    label              | Integrity |
 |   User &  |--------------------->>|   Digest  |
 |  Provider |                       |   Cache   |
 +-----------+                       +-----------+
       ^                                   |
       ^                                   |  Digest list OR
       |                                   |  directory
       |  Digest list OR                   v
       |  directory                        v
       |                             +-----------+
       |                             |           |
       +-----------------------------|    VFS    |
                                     |           |
                                     +-----------+


 Allowed:

    File to verify     +-> DEB digest list
                       |
    label: DEB  -------+


 Valid but not supported:

    File to verify     +-> File to verify        +-> Flatpak digest list
                       |   (DEB digest list)     |
    label: DEB  -------+   label: Flatpak  ------+


 Not allowed:

    +-> File to verify
    |   (DEB digest list)
    |   label: DEB  -----+
    |                    |
    +---------X----------+


 Not allowed:

    +-> File to verify          +-> File to verify
    |   (DEB digest list)       |   (Flatpak digest list)
    |   label: Flatpak  --------+   label: DEB  -----+
    |                                                |
    +----------------------X-------------------------+

In the top half, if the Integrity User and the Integrity Provider are
implemented by the same component, it might end up requesting the Integrity
Digest Cache to verify with a digest list the digest list that was
originally requested to verify the file to verify.

In the bottom half, there are the allowed and not allowed cases. The only
allowed case is when the file to verify is not a digest list and it needs
to be verified with a digest list. Verifying digest lists with other digest
lists that don't cause loops could be allowed but it is currently not
supported. On the other hand, any digest list opening sequence that causes
a loop is not allowed.

The main reason is that opening a digest list might require taking internal
locks, and reopening the same file would wait forever for the same lock to
be released. Another reason is digest cache circular dependency, which
would cause a digest cache initialization wait forever on a digest cache
already waiting the former digest cache to be initialized.

The previous scenarios cover one single Integrity User interacting with the
Integrity Digest Cache. A further scenario to consider is when two
Integrity Users take their own lock on a file before calling the Integrity
Digest Cache and cross their paths causing an ABBA deadlock type, as
depicted in the figure below.

::

                         ABBA deadlock
 +----------+                                     +----------+
 |Integrity |            +-----------+            |Integrity |
 |  User A  |   Lock A   | Integrity |   Lock B   |  User B  |
 |          |------------|   Digest  |------------|          |
 |Integrity |            |   Cache   |            |Integrity |
 |Provider B|            +-----------+            |Provider A|
 +----------+                |   |                +----------+
       ^       Waiting for A |   | Waiting for B        ^
       :                     |   |                      :
       :                     |   |                      :
 File to verify <-----X------+   +------X-----> File to verify
 (Flatpak       if A before B     if B before A (DEB
 digest list)                                   digest list)
 label: DEB                                     label: Flatpak

Deadlock avoidance is enforced internally by the Integrity Digest Cache by
assigning a role to the files being accessed. If a query is performed on a
file, then the file is labeled as file to verify. If the digest is looked
in a file, the file is labeled as digest list. A file cannot have
simultaneously both roles, so the ABBA is avoided because if A locks first
B cannot use the A's file as digest list and vice-versa.


.. _digest_cache_lookup_module:

Lookup module
-------------

The Digest Cache Lookup module is responsible to obtain a digest cache from
the Digest Cache Management module and lookup a digest in it. The lookup
process is depicted in the figure below.

::

 File to verify
 label
      :
      v
 +-------------------+
 |  Integrity User   |
 |                   |
 | Calculate digest  |
 | of file to verify |
 +-------------------+
      |            ^
      | File to    ^  Digest cache serial
      | verify,    |
      | label,     |
      | Query      |
      | parameters |
      v            |
      v            |
 +---------------------------------------------------------------------+
 | Lookup Module                                                       |
 |                                                                     |
 | Method #1: dir entries lookup                                       |
 |                                                                     |
 |   Directory digest cache                                            |
 |   |-- dir entries caches (indexed by file digests)                  |
 |   `-- dir entries  --dref--> each file digest cache                 |
 |        |                                                            |
 |        | file lookup (each directory entry)                         |
 |        v                                                            |
 |   Directory/                                                        |
 |   |-- DEB      --sref--> File digest cache                          |
 |   |                      `-- digests                                |
 |   |-- RPM      --sref--> File digest cache                          |
 |   |                      `-- digests                                |
 |   `-- Flatpak  --sref--> File digest cache                          |
 |                          `-- digests                                |
 |                                                                     |
 | Method #2: dir cache lookup                                         |
 |                                                                     |
 |   Directory digest cache                                            |
 |   |-- dir entries caches (indexed by file digests)                  |
 |   `-- dir entries  --dref--> File digest cache                      |
 |                              `-- digests                            |
 |                                                                     |
 | Method #3: file cache lookup                                        |
 |                                                                     |
 |   File digest cache                                                 |
 |   `-- digests                                                       |
 |                                                                     |
 +---------------------------------------------------------------------+
    |          ^           |            ^                |
    | File to  | Digest    | Query      | Digest         | Query
    | verify,  | cache     | parameters | cache          | parameters,
    | label    |           | (before    | (before        | Digest cache
    |          |           | lookup)    | lookup)        | serial
    |          |           |            |                | (after
    |          |           |            |                | lookup)
    v          |           v            |                v
 +------------------+  +----------------------------------------------+
 |    Management    |  |                    Result                    |
 |      Module      |  |                    Module                    |
 +------------------+  +----------------------------------------------+

 --sref-->  Storage reference
 --dref-->  Directory reference

The Integrity User requests to the Digest Cache Lookup module to lookup the
digest of file to verify, calculated at the time of file to verify access.
The Digest Cache Lookup module first checks with the Digest Cache Result
module if a query for the file to verify with the same parameters was
already performed, and gets back the matching digest cache if it was.

Then, if there is no previous result, the Digest Cache Lookup module
requests the Digest Cache Management module to return a digest cache for
file to verify.

At this point the Digest Cache Lookup module looks up the file to verify
digest with three methods, depending on the type of digest cache (either
file or directory) returned by the Digest Cache Management/Result module:

- *Directory entry digest cache hash table lookup (slow)*: the Digest Cache
  Lookup module iterates over the directory entries of the directory digest
  cache; for each directory entry, it requests the Digest Cache Management
  module to provide a file digest cache for it (unless the directory entry
  has already a directory reference to it); it then adds a directory
  reference from the directory entry to the file digest cache and indexes
  the file digest cache by the digests the latter contains; finally, it
  performs the digest lookup in the file digest cache and returns its
  serial to the Integrity User if the digest is found;

- *Directory digest cache hash table lookup (fast)*: the Digest Cache
  Lookup module searches the digest in the directory digest cache hash
  table; if the digest is found, it returns immediately the serial of the
  indexed file digest cache to the Integrity User;

- *File digest cache hash table lookup*: if the Digest Cache Management
  module returned a file digest cache for file to verify, or the Digest
  Cache Result module returned one for an already performed query, the
  Digest Cache Lookup module simply searches the digest in the file
  digest cache hash table and if found, returns the serial of the file
  digest cache to the Integrity User.

In order to speed up the next queries, and to revalidate the query results,
the Digest Cache Lookup module also sends on query success the query
parameters and the found digest cache serial to the Digest Cache Result
module.

An example of when the slow or fast directory digest cache lookup are
selected is depicted in the figure below.

::

 Query #1: File to verify #1 (RPM)

   Directory digest cache
   |-- file lookup: DEB      --dref--> File digest cache (DEB)
   |                                   `-- digests
   |-- file lookup: RPM      --dref--> File digest cache (RPM)
   |                                   `-- digests: Digest found
   `-- file lookup: Flatpak  (not needed)


 Query #2: File to verify #2 (RPM)

   Directory digest cache
   |-- indexed DEB
   `-- indexed RPM           --------> File digest cache (RPM)
                                       `-- digests: Digest found


 Query #3: File to verify #3 (Flatpak)

   Directory digest cache
   |-- indexed DEB
   |-- indexed RPM
   |-- file lookup: DEB      (already done)
   |-- file lookup: RPM      (already done)
   `-- file lookup: Flatpak  --dref--> File digest cache (Flatpak)
                                       `-- digests: Digest found


 Query #4: File to verify #4 (Flatpak)

   Directory digest cache
   |-- indexed DEB
   |-- indexed RPM
   `-- indexed Flatpak       --------> File digest cache (Flatpak)
                                       `-- digests: Digest found

Initially the directory digest cache is empty (it just contains the
directory entries). When query #1 is executed, the Digest Cache Lookup does
the slow lookup, adds a directory reference of the iterated digest caches
to the directory digest cache and indexes each directory entry digest cache
by the digests it contains.

At query #2, the digest of the passed file to verify is in the same digest
list as the previous one. Then, the Digest Cache Lookup module does the
fast lookup, since the digest of the queried file to verify is found as an
index in the directory digest cache. It returns the serial of the indexed
file digest cache.

At query #3, the queried digest is not in the directory digest cache. The
Digest Cache Lookup module does again the slow lookup, resumes the
iteration from after the directory entry of query #1, adds a directory
reference for the found file digest cache and indexes its digests.

Finally, during query #4, the Digest Cache Lookup module does again the
fast lookup, since the digest is found as an index in the directory digest
cache, and returns the serial of indexed file digest cache.


Verification module
-------------------

.. _verif_data_set:

Setting verification data
~~~~~~~~~~~~~~~~~~~~~~~~~

When the Digest Cache Initialization module requests the VFS to read the
digest list, the latter passes the digest list content through the LSM
infrastructure to the Integrity Providers, after the read and before
returning the content to the Digest Cache Initialization module.

The Integrity Providers might or might not process the digest list,
depending on the loaded policy. IMA could for example measure or appraise
the digest list.

After the digest list evaluation, each Integrity Provider invokes the
Digest Cache Verification module, as depicted in the figure below.

::

 +------------+                  +-----------------------------+
 | Integrity  |  Digest list,    | Verification Module         |
 |  Provider  |  Integrity       |                             |
 |            |  Provider ID,    | Add new verification data   |
 |  measure/  |  Verification    |                             |
 |  appraise  |  data            |   File digest cache         |
 |            |---------------->>|   `-- verif. data           |
 +------------+                  +-----------------------------+
       ^                               |              ^
       ^  Digest list                  | Digest list  | File digest
       |                               v              | cache
 +------------+                  +-----------------------------+
 |            |                  |         Management          |
 |  VFS+LSM   |                  |           Module            |
 |            |                  +-----------------------------+
 +------------+

First, the Digest Cache Verification module passes the digest list from the
Integrity Provider to the Digest Cache Management module, so that the
latter can return the file digest cache being created.

Then, the Digest Cache Verification module adds the verification data
supplied by the Integrity Provider, keyed by the Integrity Provider ID, to
the digest cache. An error is returned if verification data with the same
ID already exist in the file digest cache (IDs should be unique).


Getting verification data
~~~~~~~~~~~~~~~~~~~~~~~~~

After obtaining a digest cache serial by the Digest Cache Lookup module,
the Integrity User requests to the Digest Cache Verification module the
verification data with a given Provider ID, as depicted in the figure
below.

::

 +------------+  Digest cache    +-----------------------------+
 |            |  serial,         | Verification Module         |
 |            |  Integrity       |                             |
 | Integrity  |  Provider ID     | Search verification data    |
 |    User    |---------------->>|                             |
 |            |                  |   File digest cache         |
 |            |<<----------------|   `-- verif. data           |
 |            |  Verification    |                             |
 +------------+  data            +-----------------------------+
                 (Provider ID)         |              ^
                                       | Digest cache | File digest
                                       | serial       | cache
                                       v              |
                                 +-----------------------------+
                                 |         Management          |
                                 |           Module            |
                                 +-----------------------------+

The Digest Cache Verification module first forwards the digest cache serial
to the Digest Cache Management module to get a temporary reference of the
file digest cache from its serial for the search.

Then, it simply searches the verification data in the digest cache, drops
the temporary reference, and returns the verification data to the Integrity
User.

At this point, the Integrity User can verify from the returned verification
data if the digest list the file digest cache was created from was
processed by the selected Integrity Provider (can be the same component
implementing the Integrity User).

If the digest list was not processed, the Integrity User ignores the digest
cache and continues its processing as if the Integrity Digest Cache didn't
exist.


Modification module
-------------------

Normally, the digest lists are stored in a persistent storage but they are
not write-protected. Thus, it can happen after a write of a digest list its
in-memory representation (the digest cache) is no longer synchronized due
to the modified content. The same applies for the directory digest cache,
when directory entries are renamed or removed.

Finally, it is possible that change does not affect the digest cache
itself, but the link between the file to verify and the digest list, or the
prefetching preference.

All these events must cause the previous lookup results to be declared as
invalid, and the new lookup requests must take into account the change.

This is the task of the Digest Cache Modification module, and it is done
as depicted in the figure below.

::

                                       +----------------+
                                       |   Management   |
                                       |     Module     |
                                       +----------------+
                                          ^          |
                             Digest list  |          | Digest
                            directory OR  |          | cache
                             Digest list  |          |
              Digest list                 |          v
              directory OR   +-----------------------------------------+
              Digest list OR | Modification Module                     |
              File to        |                                         |
 +----------+ verify,        | Mark digest cache as reset:             |
 |          | label          |   Digest cache (RESET)                  |
 |   VFS    |-------------->>|                                         |
 |          |                | Notify digest list location change      |
 |          |                |                                         |
 |          |                | Reset prefetching preference            |
 +----------+                |                                         |
       ^                     |                                         |
       ^ Digest list         +-----------------------------------------+
       | directory OR                            |
       | Digest list OR                          | File to verify,
       | File to                                 | label
       | verify,                                 v
       | label                          +-----------------+
       |                                |      Result     |
       |                                |      Module     |
 +----------+                           +-----------------+
 |  Other   |
 |Components|
 +----------+

When the Other Components request to the VFS to write/create a digest list,
to rename/delete a directory entry or to modify/delete the file to verify
label, the latter informs the Digest Cache Modification module about the
change.

The Digest Cache Modification module first invokes the Digest Cache
Management module to obtain the file or directory digest cache from the
filesystem object supplied by the VFS.

If the change affects the digest cache itself, the Digest Cache
Modification module marks the affected digest cache as reset, which causes
all the previous lookup results based on it invalid, and the storage
references from the digest list and digest list directory to be released.

If the change affects the link between the file to verify and the digest
list, the Digest Cache Modification Module invokes the Digest Cache Result
module, to clear all the previous cached query results.

If the change affects the prefetching preference, the current preference is
reset and will be evaluated at the next digest cache request.


Result module
-------------

The Digest Cache Result module has two purposes. First, help the Integrity
Users which don't cache the serial of the found digest cache, to not incur
the overhead of the digest lookup. Second, to report to the Integrity Users
that cache the found digest cache serial whether that lookup result is
still valid or not.

The Digest Cache Result module is depicted in the figure below.

::

                          +--------------+      +----------------+
                          |    Lookup    |      |   Management   |
                          |    Module    |      |     Module     |
                          +--------------+      +----------------+
                                 | Query           ^          |
                                 | parameters,     | Digest   | File
                                 | Digest cache    | cache    | digest
                                 | serial          | serial   | cache
                                 v                 |          v
                        +----------------------------------------------+
 +---------+            | Result Module                                |
 |Integrity| File to    |                                              |
 |   User  | verify,    | File to verify, label                        |
 |         | label,     | |-- Query parameters | Digest cache serial   |
 |         | Digest     | `-- Query parameters | Digest cache serial   |
 |         | cache      |                                              |
 |         | serial     | File to verify, label                        |
 |         |---------->>| `-- Query parameters | Digest cache serial   |
 |         |            |                                              |
 |         |<<----------|                                              |
 |         | Result     |                                              |
 |         | valid/     |                                              |
 |         | not        |                                              |
 +---------+ valid      +----------------------------------------------+
                                         ^
                                         | File to verify,
                                         | label
                                         |
                                 +---------------+
                                 |  Modification |
                                 |     Module    |
                                 +---------------+

As already mentioned in :ref:`digest_cache_lookup_module`, the Digest Cache
Lookup Module stores in the Digest Cache Result module, the result of the
successful queries. They are stored and organized per file to verify.

Whenever Integrity Users want to check if the previous lookup result is
still valid, they request the Digest Cache Result module to check if the
query parameters (digest algorithm and digest type) and the digest cache
serial they passed are still in the per file to verify list of query
results.

The per file to verify list will be cleared upon invocation by the Digest
Cache Modification module, when the link between the file to verify and the
digest list changed.

The Digest Cache Result module will additionally use the Digest Cache
Management module to obtain the found file digest cache from the passed
digest cache serial and check if the digest cache was reset by the Digest
Cache Modification module.


Debugging module
----------------

The last module to introduce is the Digest Cache Debugging module. It
allows a tester to act on behalf of the Digest Cache modules or the
Integrity User. It is depicted in the figure below.

::

                      +-------------------------+
                      | Debugging Module        |
                      |                         |
 +--------+  Test     | Parse and execute       |       +--------------+
 |        |  commands | commands (stateful)     |       |              |
 |        |--------->>|                         |------>| Digest Cache |
 | Tester |           |   Module state          |       |   Modules    |
 |        |<<---------|                         |<------|              |
 |        |  Command  |                         |       |              |
 +--------+  result   |                         |       +--------------+
                      +-------------------------+


The testing scenarios that can be realized with the Digest Cache Debugging
module are:

- Act on behalf of the Digest Cache Lookup module and request a digest
  cache to the Digest Cache Management module;

- Act as an Integrity Provider and supply verification data for a digest
  cache;

- Act as an Integrity User and request to lookup a digest or to read
  verification data.

The obtained digest caches references or serials and data are retained in
the Digest Cache Debugging module as the module state.
