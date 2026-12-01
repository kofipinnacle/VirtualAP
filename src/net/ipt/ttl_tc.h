/* TC fallback for kernels without the netfilter TTL target.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef VAP_TTL_TC_H
#define VAP_TTL_TC_H

#include <stdbool.h>

bool ttl_tc_supported(void);
bool ttl_tc_active(void);
int ttl_tc_apply(int ttl);
void ttl_tc_clear(void);

#endif
