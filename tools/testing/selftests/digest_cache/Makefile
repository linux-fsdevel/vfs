# SPDX-License-Identifier: GPL-2.0 OR MIT
TEST_GEN_PROGS_EXTENDED = digest_cache_kern.ko

$(OUTPUT)/%.ko: $(wildcard common.[ch]) testmod/Makefile testmod/kern.c
	$(call msg,MOD,,$@)
	$(Q)$(MAKE) -C testmod
	$(Q)cp testmod/digest_cache_kern.ko $@

LOCAL_HDRS += common.h
CFLAGS += -ggdb -Wall -Wextra $(KHDR_INCLUDES)

override define CLEAN
	$(call msg,CLEAN)
	$(Q)$(MAKE) -C testmod clean
	rm -Rf *.o *.gcno .*.o.cmd
endef

include ../lib.mk
