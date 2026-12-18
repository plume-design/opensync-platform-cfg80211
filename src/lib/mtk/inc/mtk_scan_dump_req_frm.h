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

#ifndef MTK_SCAN_DUMP_REQ_FRM_H_INCLUDED
#define MTK_SCAN_DUMP_REQ_FRM_H_INCLUDED

#include <cr.h>
#include <mtk_vendor_nl80211_copy.h>
#include <os_types.h>
#include <stdbool.h>

typedef struct mtk_scan_dump_req_frm_fetcher mtk_scan_dump_req_frm_fetcher_t;

mtk_scan_dump_req_frm_fetcher_t *mtk_scan_dump_req_frm_fetcher(cr_context_t *ctx, const char *vif_name);
bool mtk_scan_dump_req_frm_fetcher_run(mtk_scan_dump_req_frm_fetcher_t *info);
void mtk_scan_dump_req_frm_fetcher_drop(mtk_scan_dump_req_frm_fetcher_t **info);

/* Accessors */
uint32_t mtk_scan_dump_req_frm_fetcher_bss_count(mtk_scan_dump_req_frm_fetcher_t *f);
os_macaddr_t mtk_scan_dump_req_frm_fetcher_bssid(const mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
char *mtk_scan_dump_req_frm_fetcher_ssid(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
uint8_t mtk_scan_dump_req_frm_fetcher_ssid_len(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
int32_t mtk_scan_dump_req_frm_fetcher_snr(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
uint32_t mtk_scan_dump_req_frm_fetcher_channel(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
char *mtk_scan_dump_req_frm_fetcher_chan_width_str(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
int32_t mtk_scan_dump_req_frm_fetcher_rssi_dbm(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
uint8_t *mtk_scan_dump_req_frm_fetcher_beacon_ies(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);
uint32_t mtk_scan_dump_req_frm_fetcher_beacon_ies_len(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx);

#endif /* MTK_SCAN_DUMP_REQ_FRM_H_INCLUDED */
