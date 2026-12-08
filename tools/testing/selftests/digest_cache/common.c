// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (C) 2023-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Add common code for testing the Integrity Digest Cache.
 */

#include "common.h"

const char *const commands_str[] = {
	FOR_EACH_COMMAND(GENERATE_DIGEST_CACHE_STRING)
};

const char *const verifs_str[] = {
	FOR_EACH_VERIF(GENERATE_DIGEST_CACHE_STRING)
};
