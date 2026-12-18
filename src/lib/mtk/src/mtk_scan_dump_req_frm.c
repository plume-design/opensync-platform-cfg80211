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

#include <const.h>
#include <cr.h>
#include <cr_goto.h>
#include <cr_nl_cmd.h>
#include <log.h>
#include <memutil.h>
#include <os.h>
#include <os_types.h>
#include <util.h>

#include <net/if.h>

#include "mtk_vendor_nl80211_copy.h"
#include <mtk_family_id.h>
#include <mtk_scan_dump_req_frm.h>
#include <mtk_vendor_cmd.h>

#define SCAN_DUMP_BSS_CHUNK 10

struct mtk_bss_entry
{
    os_macaddr_t bssid;       // BSSID
    char ssid[SSID_LEN];      // SSID (null-terminated)
    uint8_t ssid_len;         // Actual SSID length
    int32_t snr;              // SNR in dB
    uint32_t channel;         // Channel number
    char chan_width_str[8];   // Channel width/bandwidth in MTK's string format, for example 20Mhz will be 20M
    int32_t rssi_dbm;         // RSSI in dBm
    uint8_t *beacon_ies;      // Raw Information Elements
    uint32_t beacon_ies_len;  // Length of Raw IEs
};

struct mtk_scan_dump_req_frm_fetcher
{
    cr_state_t state;
    cr_context_t *ctx;
    cr_nl_cmd_t *family_id;
    cr_nl_cmd_t *scan_dump_req;

    bool ok;
    int ifindex;
    void *data;
    uint32_t len;

    char *vif_name;

    struct mtk_bss_entry *bss_entries;  // Dynamic array of BSS info
    uint32_t bss_count;                 // Current number of BSS entries in bss_entries
    uint32_t chunk_count;               // Number of SCAN_DUMP_BSS_CHUNK chunks fetched
    uint32_t chunk_bss_count;           // Number of bss entries found in the current chunk
};

mtk_scan_dump_req_frm_fetcher_t *mtk_scan_dump_req_frm_fetcher(cr_context_t *ctx, const char *vif_name)
{
    if (WARN_ON(vif_name == NULL)) return NULL;
    mtk_scan_dump_req_frm_fetcher_t *f = CALLOC(1, sizeof(*f));
    f->ctx = ctx;
    f->vif_name = STRDUP(vif_name);
    f->bss_count = 0;
    f->bss_entries = NULL;
    f->chunk_count = 0;
    return f;
}

static bool mtk_scan_dump_req_frm_fetcher_parse(mtk_scan_dump_req_frm_fetcher_t *f)
{
    if (f == NULL) return false;
    if (cr_nl_cmd_is_ok(f->scan_dump_req) == false) return false;

    struct nl_msg **resp = cr_nl_cmd_resps(f->scan_dump_req);
    while (resp && *resp)
    {
        f->data = NULL;
        f->len = 0;

        if (mtk_vendor_cmd_scan_dump_parse(*resp, &f->data, &f->len))
        {
            struct nlattr *nla;
            int remaining;
            f->chunk_bss_count = 0;
            int err = 0;
            nla_for_each_attr(nla, f->data, f->len, remaining)
            {
                if (nla_len(nla) < 1) continue;

                f->bss_entries = REALLOC(f->bss_entries, (f->bss_count + 1) * sizeof(struct mtk_bss_entry));

                struct mtk_bss_entry *bss = &f->bss_entries[f->bss_count];
                memset(bss, 0, sizeof(*bss));

                struct nlattr *bss_tb[MTK_NL80211_VENDOR_ATTR_SCAN_MAX + 1];
                err = nla_parse_nested(bss_tb, ARRAY_SIZE(bss_tb) - 1, nla, NULL);
                if (err) continue;

                /* BSSID */
                const struct nlattr *bssid_attr = bss_tb[MTK_NL80211_VENDOR_ATTR_GET_SCAN_RESULT_BSSID];
                if (bssid_attr && nla_len(bssid_attr) >= 6)
                {
                    uint8_t *bssid = (uint8_t *)nla_data(bssid_attr);
                    memcpy(bss->bssid.addr, bssid, 6);
                }

                /* SSID */
                const struct nlattr *ssid_attr = bss_tb[MTK_NL80211_VENDOR_ATTR_GET_SCAN_RESULT_SSID];
                if (ssid_attr)
                {
                    char *ssid = (char *)nla_data(ssid_attr);
                    int ssid_len = nla_len(ssid_attr);
                    ssize_t copied = STRSCPY_LEN(bss->ssid, ssid, ssid_len);
                    bss->ssid_len = (copied > 0) ? copied : 0;
                }

                /* channel */
                const struct nlattr *ch_attr = bss_tb[MTK_NL80211_VENDOR_ATTR_GET_SCAN_RESULT_CH];
                if (ch_attr)
                {
                    uint32_t channel = nla_get_u32(ch_attr);
                    bss->channel = channel;
                }

                /* channel width */
                const struct nlattr *bw_attr = bss_tb[MTK_NL80211_VENDOR_ATTR_GET_SCAN_RESULT_BW];
                if (bw_attr)
                {
                    char *chan_width_str = (char *)nla_data(bw_attr);
                    int chan_width_len = nla_len(bw_attr);
                    STRSCPY_LEN(bss->chan_width_str, chan_width_str, chan_width_len);
                }

                // RSSI
                const struct nlattr *rssi_attr = bss_tb[MTK_NL80211_VENDOR_ATTR_GET_SCAN_RESULT_RSSI];
                if (rssi_attr)
                {
                    int8_t rssi_dbm = nla_get_u8(rssi_attr);
                    bss->rssi_dbm = rssi_dbm;
                }

                /* beacon IEs */
                const struct nlattr *rawies_attr = bss_tb[MTK_NL80211_VENDOR_ATTR_GET_SCAN_RESULT_RAWIES];
                if (rawies_attr)
                {
                    uint32_t beacon_ies_len = nla_len(rawies_attr);
                    uint8_t *beacon_ies = (uint8_t *)nla_data(rawies_attr);
                    bss->beacon_ies_len = beacon_ies_len;
                    bss->beacon_ies = MEMNDUP(beacon_ies, beacon_ies_len);
                }

                f->bss_count++;
                f->chunk_bss_count++;
            }
            LOGT("scan dump parse: received %u BSS entries in %u. chunk", f->chunk_bss_count, f->chunk_count + 1);

            return true;
        }

        resp++;
    }
    return false;
}

bool mtk_scan_dump_req_frm_fetcher_run(mtk_scan_dump_req_frm_fetcher_t *f)
{
    if (f == NULL) return true;
    CR_BEGIN(&f->state);
    f->ifindex = if_nametoindex(f->vif_name);

    f->family_id = cr_nl_cmd(NULL, NETLINK_GENERIC, mtk_family_id_msg());
    while (cr_nl_cmd_run(f->family_id) == false)
    {
        CR_YIELD(&f->state);
    }

    /* Get scan dumps in chunks since the scan command requires a start and end index */
    while (true)
    {
        /* Free command from previous iteration to prevent memory and fd leak.
         * The final command is freed in the drop function.
         */
        cr_nl_cmd_drop(&f->scan_dump_req);

        f->scan_dump_req = cr_nl_cmd(
                f->ctx,
                NETLINK_GENERIC,
                mtk_vendor_cmd_scan_dump(
                        mtk_family_id_parse(cr_nl_cmd_resp(f->family_id)),
                        f->ifindex,
                        f->chunk_count * SCAN_DUMP_BSS_CHUNK,
                        (f->chunk_count + 1) * SCAN_DUMP_BSS_CHUNK));
        while (cr_nl_cmd_run(f->scan_dump_req) == false)
        {
            CR_YIELD(&f->state);
        }
        f->ok = mtk_scan_dump_req_frm_fetcher_parse(f);
        if (!f->ok) break;
        /* If less than a full chunk was received, we are done */
        if (f->chunk_bss_count != SCAN_DUMP_BSS_CHUNK) break;
        f->chunk_count++;
    }

    CR_END(&f->state);
}

uint32_t mtk_scan_dump_req_frm_fetcher_bss_count(mtk_scan_dump_req_frm_fetcher_t *f)
{
    if (f == NULL) return 0;
    if (f->ok == false) return 0;
    return f->bss_count;
}

os_macaddr_t mtk_scan_dump_req_frm_fetcher_bssid(const mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    static const os_macaddr_t invalid_mac = {{0, 0, 0, 0, 0, 0}};
    if (f == NULL) return invalid_mac;
    if (f->ok == false) return invalid_mac;
    if (idx >= f->bss_count) return invalid_mac;
    return f->bss_entries[idx].bssid;
}

char *mtk_scan_dump_req_frm_fetcher_ssid(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return NULL;
    if (f->ok == false) return NULL;
    if (idx >= f->bss_count) return NULL;
    return f->bss_entries[idx].ssid;
}

uint8_t mtk_scan_dump_req_frm_fetcher_ssid_len(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return 0;
    if (f->ok == false) return 0;
    if (idx >= f->bss_count) return 0;
    return f->bss_entries[idx].ssid_len;
}

uint32_t mtk_scan_dump_req_frm_fetcher_channel(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return 0;
    if (f->ok == false) return 0;
    if (idx >= f->bss_count) return 0;
    return f->bss_entries[idx].channel;
}

char *mtk_scan_dump_req_frm_fetcher_chan_width_str(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return NULL;
    if (f->ok == false) return NULL;
    if (idx >= f->bss_count) return NULL;
    return f->bss_entries[idx].chan_width_str;
}

int32_t mtk_scan_dump_req_frm_fetcher_rssi_dbm(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return -1;
    if (f->ok == false) return -1;
    if (idx >= f->bss_count) return -1;
    return f->bss_entries[idx].rssi_dbm;
}

uint8_t *mtk_scan_dump_req_frm_fetcher_beacon_ies(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return 0;
    if (f->ok == false) return 0;
    if (idx >= f->bss_count) return 0;
    return f->bss_entries[idx].beacon_ies;
}

uint32_t mtk_scan_dump_req_frm_fetcher_beacon_ies_len(mtk_scan_dump_req_frm_fetcher_t *f, uint32_t idx)
{
    if (f == NULL) return 0;
    if (f->ok == false) return 0;
    if (idx >= f->bss_count) return 0;
    return f->bss_entries[idx].beacon_ies_len;
}

void mtk_scan_dump_req_frm_fetcher_drop(mtk_scan_dump_req_frm_fetcher_t **f)
{
    if (*f == NULL) return;

    /* Free all allocated beacon IEs from BSS entries */
    for (uint32_t i = 0; i < (*f)->bss_count; i++)
    {
        if ((*f)->bss_entries[i].beacon_ies != NULL)
        {
            FREE((*f)->bss_entries[i].beacon_ies);
            (*f)->bss_entries[i].beacon_ies = NULL;
            (*f)->bss_entries[i].beacon_ies_len = 0;
        }
    }

    /* Free the dynamic BSS entries array */
    FREE((*f)->bss_entries);
    (*f)->bss_entries = NULL;
    (*f)->bss_count = 0;

    cr_nl_cmd_drop(&(*f)->scan_dump_req);
    cr_nl_cmd_drop(&(*f)->family_id);
    FREE((*f)->vif_name);
    FREE(*f);
    *f = NULL;
}
