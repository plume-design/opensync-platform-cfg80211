/*
Copyright (c) 2020, Plume Design Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
   2. Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
   3. Neither the name of the Plume Design Inc. nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL Plume Design Inc. BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifndef MTK_AP_BSS_INFO_H_INCLUDED
#define MTK_AP_BSS_INFO_H_INCLUDED

#include <cr.h>
#include <mtk_vendor_cmd.h>
#include <stdbool.h>

/* Per-BSS MBO / OCE / station limit configuration over MTK vendor nl80211.
 *
 * mt_wifi owns the AP SME, so hostapd cannot drive any of this. Both halves
 * go through MTK_NL80211_VENDOR_SUBCMD_{SET,GET}_AP_BSS on the VIF's netdev.
 */

struct mtk_ap_bss_info;
typedef struct mtk_ap_bss_info mtk_ap_bss_info_t;

mtk_ap_bss_info_t *mtk_ap_bss_info_fetcher(cr_context_t *ctx, const char *vif_name);
bool mtk_ap_bss_info_fetcher_run(mtk_ap_bss_info_t *f);
/* Returns NULL when the driver did not answer or answered with nothing. */
const struct mtk_ap_bss_cfg *mtk_ap_bss_info_fetcher_get(const mtk_ap_bss_info_t *f);

mtk_ap_bss_info_t *mtk_ap_bss_info_setter(cr_context_t *ctx, const char *vif_name, const struct mtk_ap_bss_cfg *cfg);
bool mtk_ap_bss_info_setter_run(mtk_ap_bss_info_t *s);
bool mtk_ap_bss_info_setter_ok(const mtk_ap_bss_info_t *s);

void mtk_ap_bss_info_drop(mtk_ap_bss_info_t **info);

#endif /* MTK_AP_BSS_INFO_H_INCLUDED */
