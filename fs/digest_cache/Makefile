# SPDX-License-Identifier: GPL-2.0 OR MIT
#
# Makefile for building the Integrity Digest Cache.

obj-$(CONFIG_INTEGRITY_DIGEST_CACHE) += digest_cache.o
obj-$(CONFIG_DIGEST_CACHE_TLV_PARSER) += parsers/tlv.o

digest_cache-y := main.o new.o sysfs.o htable.o parsers.o populate.o modsig.o \
		  verif.o dir.o reset.o result.o
