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

/* libc */
#include <string.h>
#include <limits.h>
#include <netinet/in.h>
//#include <net/if.h>
//#include <linux/if_arp.h> /* ARPHRD_IEEE80211 */
#include <glob.h>
#include <inttypes.h>
#include <errno.h>
#include <libgen.h>

/* 3rd party */
#include <netlink/msg.h>
#include <netlink/genl/genl.h>
#include <linux/nl80211.h>
#include <linux/wireless.h>

/* opensync */
#include <ds_tree.h>
#include <memutil.h>
#include <util.h>
#include <const.h>
#include <os_nif.h>
#include <log.h>
#include <rq.h>
#include <nl.h>
#include <nl_80211.h>
#include <kconfig.h>

#include <cr_nl_cmd.h>
#include <mtk_ap_bss_info.h>
#include <mtk_ap_mld_info.h>
#include <mtk_sta_mld_info.h>
#include <mtk_assoc_req_frm.h>
#include <mtk_dfs_cac_req_frm.h>
#include <mtk_vendor_event.h>
#include <mtk_vendor_cmd.h>
#include <mtk_scan_dump_req_frm.h>

/* osw */
#include <osw_drv.h>
#include <osw_state.h>
#include <osw_module.h>
#include <osw_drv_nl80211.h>
#include <osw_hostap.h>
#include <osw_drv_common.h>
#include <osw_time.h>
#include <osw_timer.h>
#include <ow_conf.h>
#include <osw_etc.h>

#define LOG_PREFIX(fmt, ...) \
    "osw: plat: cfg80211: " fmt, \
    ##__VA_ARGS__

#define LOG_PREFIX_PHY(phy_name, fmt, ...) \
    LOG_PREFIX("%s: " fmt, \
    phy_name, \
    ##__VA_ARGS__)

#define LOG_PREFIX_VIF(phy_name, vif_name, fmt, ...) \
    LOG_PREFIX_PHY(phy_name, "%s: " fmt, \
    vif_name, \
    ##__VA_ARGS__)

#define LOG_PREFIX_STA(phy_name, vif_name, sta_addr, fmt, ...) \
    LOG_PREFIX_VIF(phy_name, vif_name, OSW_HWADDR_FMT": " fmt, \
    OSW_HWADDR_ARG(sta_addr), \
    ##__VA_ARGS__)

#define BUFFER_SIZE 64

#include "osw_plat_cfg80211_drv_id.c.h"
#include "osw_plat_cfg80211_mtk_atf.c.h"
#include "osw_plat_cfg80211_logan_mbo_oce.c.h"

/* This is the global module state. Anything
 * long-running (sockets, observers) should go
 * here.
 */
struct osw_plat_cfg80211 {
    struct osw_state_observer state_obs;
    struct nl_conn *nl_conn;
    struct nl_conn_subscription *nl_conn_sub;
    struct osw_drv_nl80211_ops *nl_ops;
    struct osw_drv_nl80211_hook *nl_hook;
    struct osw_hostap *hostap;
    struct osw_hostap_hook *hostap_hook;
    struct osw_drv *drv_nl80211;
    bool rsno_supported;            /* RSNO (RSN Overriding) engine present in wpa_supplicant */
    bool wpas_has_rsn_overriding;   /* wpa_supplicant parses the 'rsn_overriding' config token */
};

static const char *
osw_plat_cfg80211_phy_name_to_wiphy_name(struct osw_plat_cfg80211 *m, const char *phy_name)
{
    if (WARN_ON(m == NULL)) return NULL;
    if (WARN_ON(phy_name == NULL)) return NULL;
    int radio_index = 0;
    const struct nl_80211_phy *phy = m->nl_ops->get_phy_info_fn(m->nl_ops, phy_name, &radio_index);
    (void)radio_index; /* unused */
    return phy ? phy->name : NULL;
}

static int
osw_plat_cfg80211_phy_name_to_radio_index(struct osw_plat_cfg80211 *m, const char *phy_name)
{
    if (WARN_ON(m == NULL)) return -1;
    if (WARN_ON(phy_name == NULL)) return -1;
    int radio_index = -1;
    const struct nl_80211_phy *phy = m->nl_ops->get_phy_info_fn(m->nl_ops, phy_name, &radio_index);
    return phy ? radio_index : -1;
}

static bool
osw_plat_cfg80211_is_enabled(void)
{
    if (osw_etc_get("osw_plat_cfg80211_DISABLED")) return false;

    return true;
}

static bool
osw_plat_cfg80211_is_disabled(void)
{
    return osw_plat_cfg80211_is_enabled() == false;
}

static const char *
osw_plat_cfg80211_wiphy_to_special_vif(const char *wiphy_name)
{
    if (wiphy_name == NULL) return NULL;
    static const char *names[] = { "ra0", "rai0", "rax0" };
    size_t i;
    for (i = 0; i < ARRAY_SIZE(names); i++) {
        const char *path = strfmta("/sys/class/net/%s/phy80211/name", names[i]);
        char *name = strchomp(file_geta(path), "\n\t ");
        if (name && strcmp(name, wiphy_name) == 0) {
            return names[i];
        }
    }
    return NULL;
}

static void
osw_plat_cfg80211_report_sta_assoc_frm(struct osw_drv *drv,
                                       const char *phy_name,
                                       const char *vif_name,
                                       const struct osw_hwaddr *sta_addr)
{
    os_macaddr_t mac;
    memcpy(&mac.addr, sta_addr->octet, sizeof(sta_addr->octet));
    mtk_assoc_req_frm_fetcher_t *f = mtk_assoc_req_frm_fetcher(NULL, vif_name, &mac);
    while (mtk_assoc_req_frm_fetcher_run(f) == false) {}
    const struct osw_drv_vif_frame_rx rx = {
        .data = mtk_assoc_req_frm_fetcher_data(f),
        .len = mtk_assoc_req_frm_fetcher_len(f),
    };
    osw_drv_report_vif_frame_rx(drv, phy_name, vif_name, &rx);
    mtk_assoc_req_frm_fetcher_drop(&f);
}

static char *osw_plat_cfg80211_hostapd_get_status(const char *vif, const char *key)
{
    char *vif_status;
    const char *k;
    char *v = NULL;
    char *kv;

    vif_status = strexa("hostapd_cli", "-i", vif, "status");
    if (!vif_status || (!strlen(vif_status))) {
        LOGD("%s: failed to get vif status", vif);
        return v;
    }

    while ((kv = strsep(&vif_status, "\r\n"))) {
        if ((k = strsep(&kv, "=")) && (v = strsep(&kv, ""))) {
            if (!strcmp(k, key)) {
                LOGD("%s: get %s=%s from hostapd status", vif, key, v);
                return strdup(v);
            }
        }
    }
    return NULL;
}

static bool
osw_plat_cfg80211_hostap_chanwidth_from_int(const int value,
                                            enum osw_hostap_conf_chanwidth *width)
{
    const enum osw_hostap_conf_chanwidth w = value;

    switch (w) {
        case OSW_HOSTAP_CONF_CHANWIDTH_20MHZ_40MHZ:
        case OSW_HOSTAP_CONF_CHANWIDTH_80MHZ:
        case OSW_HOSTAP_CONF_CHANWIDTH_160MHZ:
        case OSW_HOSTAP_CONF_CHANWIDTH_80P80MHZ:
        case OSW_HOSTAP_CONF_CHANWIDTH_320MHZ:
            *width = w;
            return true;
    }
    return false;
}

static void
osw_plat_cfg80211_update_dfs_status(
        const char *phy_name,
        const char *vif_name,
        struct osw_drv_phy_state *state)
{
    char *cur_freq_str = NULL;
    char *freq_seg0_idx_str = NULL;
    char *oper_chwidth_str = NULL;
    char *vap_state = NULL;

    cur_freq_str = osw_plat_cfg80211_hostapd_get_status(vif_name, "freq");
    if (!cur_freq_str) goto end;
    const int cur_freq = atoi(cur_freq_str);
    if (osw_freq_to_band(cur_freq) != OSW_BAND_5GHZ) goto end;

    freq_seg0_idx_str = osw_plat_cfg80211_hostapd_get_status(vif_name, "vht_oper_centr_freq_seg0_idx");
    if (!freq_seg0_idx_str) goto end;
    const int freq_seg0_idx = atoi(freq_seg0_idx_str);

    oper_chwidth_str = osw_plat_cfg80211_hostapd_get_status(vif_name, "vht_oper_chwidth");
    if (!oper_chwidth_str) goto end;
    enum osw_hostap_conf_chanwidth oper_chwidth;
    if (osw_plat_cfg80211_hostap_chanwidth_from_int(atoi(oper_chwidth_str), &oper_chwidth) == false) {
        LOGW(LOG_PREFIX_VIF(phy_name, vif_name, "unknown vht_oper_chwidth: %s"), oper_chwidth_str);
        goto end;
    }

    vap_state = osw_plat_cfg80211_hostapd_get_status(vif_name, "state");
    if (!vap_state) goto end;

    int freq_min = 0;
    int center_freq;
    int freq_max = 0;

    /* center freq = 5 GHz + (5 * index) */
    center_freq = 5000 + 5 * freq_seg0_idx;

    mtk_dfs_cac_req_frm_fetcher_t *f = mtk_dfs_cac_req_frm_fetcher(NULL, vif_name);
    while (mtk_dfs_cac_req_frm_fetcher_run(f) == false) {}

    const int cac_active = mtk_dfs_cac_req_frm_fetcher_cac_active(f);
    const int ch_num = mtk_dfs_cac_req_frm_fetcher_ch_num(f);

    if (cac_active >= 0 && ch_num > 0) {
        center_freq = osw_chan_to_freq(OSW_BAND_5GHZ, ch_num);
    }
    mtk_dfs_cac_req_frm_fetcher_drop(&f);

    switch (oper_chwidth) {
        case OSW_HOSTAP_CONF_CHANWIDTH_80MHZ:
            freq_min = center_freq - 40;
            freq_max = center_freq + 40;
            break;
        case OSW_HOSTAP_CONF_CHANWIDTH_160MHZ:
            freq_min = center_freq - 80;
            freq_max = center_freq + 80;
            break;
        // TODO: More BW support
        case OSW_HOSTAP_CONF_CHANWIDTH_20MHZ_40MHZ:
        case OSW_HOSTAP_CONF_CHANWIDTH_80P80MHZ:
        case OSW_HOSTAP_CONF_CHANWIDTH_320MHZ:
            goto end;
    }

    const size_t n_cs = state->n_channel_states;
    size_t i;
    for (i = 0; i < n_cs; i++) {
        struct osw_channel_state *cs = &state->channel_states[i];
        const struct osw_channel *c = &cs->channel;

        if ((c->control_freq_mhz >= freq_min) &&
            (c->control_freq_mhz <= freq_max) &&
            (cac_active == 1)) {
                LOGD(LOG_PREFIX_VIF(phy_name, vif_name, "cac start on %d"), c->control_freq_mhz);
                cs->dfs_state = OSW_CHANNEL_DFS_CAC_IN_PROGRESS;
        }

        if ((c->control_freq_mhz >= freq_min) &&
            (c->control_freq_mhz <= freq_max) &&
            (!strcmp(vap_state, "DFS"))) {
            LOGD(LOG_PREFIX_VIF(phy_name, vif_name, "cac start on %d"), c->control_freq_mhz);
            cs->dfs_state = OSW_CHANNEL_DFS_CAC_IN_PROGRESS;
        }
    }

end:
    FREE(cur_freq_str);
    FREE(vap_state);
    FREE(oper_chwidth_str);
    FREE(freq_seg0_idx_str);
}

static void
osw_plat_logan_conf_vif_ap_bcn_int(struct osw_drv_vif_config *vif)
{
    struct osw_drv_vif_config_ap *ap = &vif->u.ap;
    if (ap->beacon_interval_tu_changed == false) return;

    const char *vif_name = vif->vif_name;
    WARN_ON(strexa("mwctl", "dev", vif_name, "set", "beacon_int", strfmta("%d", ap->beacon_interval_tu)) == NULL);
}

static void
osw_plat_logan_conf_vif_ap_acl(struct osw_drv_phy_config *phy,
                             struct osw_drv_vif_config *vif)
{
    struct osw_drv_vif_config_ap *ap = &vif->u.ap;
    if (ap->acl_changed == false) return;

    const char *vif_name = vif->vif_name;

    /* root@opensync:/# mwctl dev ra2 acl show_all
     * policy=2
     * root@opensync:/# */
    WARN_ON(strexa("mwctl", "dev", vif_name, "acl", "clear_all") == NULL);

    size_t i;
    for (i = 0; i < ap->acl.count; i++) {
        const struct osw_hwaddr *mac = &ap->acl.list[i];
        struct osw_hwaddr_str buf;
        const char *str = osw_hwaddr2str(mac, &buf);
        if (WARN_ON(str == NULL)) continue;
        WARN_ON(strexa("mwctl", "dev", vif_name, "acl", strfmta("add=%s", str)) == NULL);
    }
}

static void
osw_plat_logan_conf_vif_ap_acl_policy(struct osw_drv_phy_config *phy,
                                    struct osw_drv_vif_config *vif)
{
    struct osw_drv_vif_config_ap *ap = &vif->u.ap;
    if (ap->acl_policy_changed == false) return;

    const char *vif_name = vif->vif_name;
    switch (ap->acl_policy) {
        case OSW_ACL_NONE:
            WARN_ON(strexa("mwctl", "dev", vif_name, "acl", "policy=0") == NULL);
            break;
        case OSW_ACL_ALLOW_LIST:
            WARN_ON(strexa("mwctl", "dev", vif_name, "acl", "policy=1") == NULL);
            break;
        case OSW_ACL_DENY_LIST:
            WARN_ON(strexa("mwctl", "dev", vif_name, "acl", "policy=2") == NULL);
            break;
    }
}

static void
osw_plat_logan_conf_vif_atf(struct osw_drv_phy_config *phy,
                            struct osw_drv_vif_config *vif)
{
    struct osw_drv_vif_config_ap *ap = &vif->u.ap;
    if (ap->airtime_precedence_changed)
    {
        osw_plat_cfg80211_mtk_atf_set_vif_precedence(phy->phy_name, vif->vif_name, ap->airtime_precedence);
    }
}

static void
osw_plat_cfg80211_conf_each_vif(struct osw_plat_cfg80211 *m,
                                struct osw_drv_phy_config *phy,
                                struct osw_drv_vif_config *vif)
{
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy->phy_name);

    (void)phy;
    (void)vif;

    switch (vif->vif_type) {
        case OSW_VIF_AP:
            if (osw_plat_cfg80211_has_mwctl(wiphy_name)) {
                osw_plat_logan_conf_vif_ap_acl_policy(phy, vif);
                osw_plat_logan_conf_vif_ap_acl(phy, vif);
                osw_plat_logan_conf_vif_ap_bcn_int(vif);
                osw_plat_logan_conf_vif_atf(phy, vif);
                osw_plat_logan_conf_vif_mbo_oce(vif);
            }
            break;
        case OSW_VIF_AP_VLAN:
            break;
        case OSW_VIF_STA:
            break;
        case OSW_VIF_UNDEFINED:
            break;
    }
}

static void
osw_plat_cfg80211_conf_phy_enabled(struct osw_plat_cfg80211 *m, struct osw_drv_phy_config *phy)
{
    if (phy->enabled_changed == false) return;

    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy->phy_name);
    const char *radio_vif = osw_plat_cfg80211_wiphy_to_special_vif(wiphy_name);
    if (radio_vif != NULL) {
        WARN_ON(os_nif_up(radio_vif, phy->enabled) == false);
    }
}

static void
osw_plat_cfg80211_conf_phy_atf_enabled(struct osw_plat_cfg80211 *m, struct osw_drv_phy_config *phy)
{
    if (phy->atf_enabled_changed == false) return;

    const char *phy_name = phy->phy_name;
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
    const bool atf_enabled = phy->atf_enabled;

    if (osw_plat_cfg80211_has_mwctl(wiphy_name)) {
        osw_plat_cfg80211_mtk_set_atf_enabled(phy_name, atf_enabled);
    }
}

static void
osw_plat_cfg80211_conf_each_phy(struct osw_plat_cfg80211 *m, struct osw_drv_conf *drv_conf)
{
    size_t i;
    for (i = 0; i < drv_conf->n_phy_list; i++) {
        struct osw_drv_phy_config *phy = &drv_conf->phy_list[i];
        osw_plat_cfg80211_conf_phy_enabled(m, phy);
        osw_plat_cfg80211_conf_phy_atf_enabled(m, phy);
        size_t j;
        for (j = 0; j < phy->vif_list.count; j++) {
            struct osw_drv_vif_config *vif = &phy->vif_list.list[j];
            osw_plat_cfg80211_conf_each_vif(m, phy, vif);
        }
    }
}

static bool
osw_plat_cfg80211_conf_need_vif_ap_disable(struct osw_drv_vif_config *vif)
{
    // use this function for configs that needs interface down
    return false;
}

static bool
osw_plat_cfg80211_conf_need_phy_disable(struct osw_drv_phy_config *phy)
{
    size_t i;
    for (i = 0; i < phy->vif_list.count; i++) {
        struct osw_drv_vif_config *vif = &phy->vif_list.list[i];
        switch (vif->vif_type) {
            case OSW_VIF_AP:
                if (osw_plat_cfg80211_conf_need_vif_ap_disable(vif))
                    return true;
                break;
            case OSW_VIF_AP_VLAN:
                break;
            case OSW_VIF_STA:
                // if (osw_plat_cfg80211_map_changed_for_vif(vif))
                //     return true;
                break;
            case OSW_VIF_UNDEFINED:
                break;
        }
    }

    return false;
}

static void
osw_plat_cfg80211_conf_disable_phys(struct osw_drv_conf *drv_conf)
{
    size_t i;
    for (i = 0; i < drv_conf->n_phy_list; i++) {
        struct osw_drv_phy_config *phy = &drv_conf->phy_list[i];
        const char *phy_name = phy->phy_name;

        if (osw_plat_cfg80211_conf_need_phy_disable(phy)) {
            LOGI(LOG_PREFIX_PHY(phy_name, "disabling for reconfig"));
            // Need to put down logic to turn phy down, or change to down the specific vif
            // WARN_ON(strexa("ip", "link", "set", "dev", vif_name, "down") == NULL);
        }
    }
}

static void
osw_plat_cfg80211_conf_enable_phys(struct osw_drv_conf *drv_conf)
{
    size_t i;
    for (i = 0; i < drv_conf->n_phy_list; i++) {
        struct osw_drv_phy_config *phy = &drv_conf->phy_list[i];
        const char *phy_name = phy->phy_name;

        if (phy->enabled) {
            if (osw_plat_cfg80211_conf_need_phy_disable(phy)) {
                LOGI(LOG_PREFIX_PHY(phy_name, "enabling after reconfig"));
            }
            // Need to put down logic to turn phy up, or change to up the specific vif
            // WARN_ON(strexa("ip", "link", "set", "dev", vif_name, "up") == NULL);
        }
    }
}

static const char *
osw_plat_cfg80211_ht40_offset_to_ext_chan_str(int ht40_offset)
{
    switch (ht40_offset)
    {
        case 1:
            return "ext_chan=above";
        case -1:
            return "ext_chan=below";
    }
    return "";
}

static const char *
osw_plat_mtk_ext_chan_str(const struct osw_channel *c)
{
    const enum osw_band band = osw_freq_to_band(c->control_freq_mhz);
    switch (band)
    {
        case OSW_BAND_2GHZ: /* fall through */
        case OSW_BAND_5GHZ:
            return osw_plat_cfg80211_ht40_offset_to_ext_chan_str(osw_channel_ht40_offset(c));
        case OSW_BAND_6GHZ:
            /* FIXME: MTK driver does not support proper center_freq0 parameter
             * For 6G 320Mhz they reuse ext_chan=above/below do determine how to set center_freq0. */
            if (c->control_freq_mhz < c->center_freq0_mhz) return "ext_chan=above";
            if (c->control_freq_mhz > c->center_freq0_mhz) return "ext_chan=below";
        case OSW_BAND_UNDEFINED:
            break;
    }
    return "";
}

static void
osw_plat_cfg80211_apply_csa(struct osw_plat_cfg80211 *m,
                            struct osw_drv_conf *drv_conf)
{
    size_t i;
    for (i = 0; i < drv_conf->n_phy_list; i++) {
        struct osw_drv_phy_config *phy = &drv_conf->phy_list[i];
        const char *phy_name = phy->phy_name;
        const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
        if (osw_plat_cfg80211_drv_id_get(wiphy_name) != OSW_PLAT_CFG80211_DRV_ID_MTK_WIFI) continue;
        size_t j;
        for (j = 0; j < phy->vif_list.count; j++) {
            struct osw_drv_vif_config *vif = &phy->vif_list.list[j];
            const struct osw_channel *c = &vif->u.ap.channel;
            const char *vif_name = vif->vif_name;

            if (vif->vif_type != OSW_VIF_AP) continue;
            if (vif->u.ap.channel_changed == false) continue;

            LOGD(LOG_PREFIX_VIF(phy_name, vif_name, "needs csa"));
            /* FIXME: implement tasker to schedule work async
             * reference commands:
             * mwctl phy <phyname> set channel [{num=<channel>|freq=<freq>}] [bw=<20|40|80|160|320>] [ext_chan=<below|above>] [ht_coex=<0|1>]
             * mwctl phy <phyname> set channel [bw=<20|40|80|160|320>] */
            WARN_ON(strexa("mwctl", "phy", wiphy_name, "set", "channel",
                    strfmta("freq=%d", c->control_freq_mhz),
                    strfmta("bw=%s", osw_channel_width_to_str(c->width)),
                    osw_plat_mtk_ext_chan_str(c)
                    ) == NULL);
            break;
        }
    }
}

static void
osw_plat_cfg80211_pre_request_config_cb(
        struct osw_drv_nl80211_hook *hook,
        struct osw_drv_conf *drv_conf,
        void *priv)
{
    struct osw_plat_cfg80211 *m = priv;
    osw_plat_cfg80211_apply_csa(m, drv_conf);

    osw_plat_cfg80211_conf_disable_phys(drv_conf);
    osw_plat_cfg80211_conf_each_phy(m, drv_conf);
    osw_plat_cfg80211_conf_enable_phys(drv_conf);

}

static bool
osw_plat_cfg80211_needs_scan_dump(const char *wiphy_name)
{
    switch (osw_plat_cfg80211_drv_id_get(wiphy_name)) {
        case OSW_PLAT_CFG80211_DRV_ID_UNKNOWN:
            return false;
        case OSW_PLAT_CFG80211_DRV_ID_MT76:
            return false; /* maybe it does? not tested */
        case OSW_PLAT_CFG80211_DRV_ID_MTK_WIFI:
            /* The driver supports scan dump via vendor command
             * as the only viable method to get scan results since
             * triggering an active scan causes packet drops and
             * beacon loss.
             */
            return true;
    }
    return false;
}

struct osw_plat_cfg80211_find_up_vif {
    struct nl_80211 *nl;
    const struct nl_80211_vif *vif;
};

static void
osw_plat_cfg80211_pre_request_stats_bss_scan_each_vif(
        const struct nl_80211_vif *vif,
        void *priv)
{
    struct osw_plat_cfg80211_find_up_vif *result = priv;
    const struct osw_state_vif_info *info = osw_state_vif_lookup_by_vif_name(vif->name);
    if (result->vif == NULL && info != NULL) {
        bool up = false;
        const bool ok = os_nif_is_up(vif->name, &up);
        if (ok && up) {
            result->vif = vif;
        }
    }
}

static int
osw_plat_cfg80211_get_freq_mhz(const uint32_t channel, const char *phy_name)
{
    const struct osw_state_phy_info *phy_info = osw_state_phy_lookup(phy_name);
    if (phy_info && phy_info->drv_state) {
        /* Try to find this channel in the phy's supported channels */
        const struct osw_drv_phy_state *phy_state = phy_info->drv_state;
        for (size_t i = 0; i < phy_state->n_channel_states; i++) {
            const struct osw_channel_state *cs = &phy_state->channel_states[i];
            const struct osw_channel *c = &cs->channel;
            /* Check if this channel matches by trying to convert using the band from this channel */
            const uint32_t ch = osw_freq_to_chan(c->control_freq_mhz);
            if (ch == channel) return c->control_freq_mhz;
        }
    }
    return 0;
}

static uint32_t
osw_plat_cfg80211_mtk_decode_chan_width(const char *bw_str)
{
    if (bw_str == NULL) return 0;

    // Parse the bandwidth from string (e.g., "20M" -> 20)
    if (strncmp(bw_str, "20M", 3) == 0) return 20;
    else if (strncmp(bw_str, "40M", 3) == 0) return 40;
    else if (strncmp(bw_str, "80M", 3) == 0) return 80;
    else if (strncmp(bw_str, "160M", 4) == 0) return 160;
    else if (strncmp(bw_str, "320M", 4) == 0) return 320;

    return 0;
}

static void
osw_plat_cfg80211_report_bss(
        struct nl_80211 *nl,
        const struct nl_80211_phy *phy,
        const struct nl_80211_vif *vif,
        struct osw_plat_cfg80211 *m)
{
    const char *wiphy_name = phy->name;

    switch (osw_plat_cfg80211_drv_id_get(wiphy_name)) {
        case OSW_PLAT_CFG80211_DRV_ID_UNKNOWN:
            return;
        case OSW_PLAT_CFG80211_DRV_ID_MT76:
            return;
        case OSW_PLAT_CFG80211_DRV_ID_MTK_WIFI:
            /* continue in the function body */
            break;
    }

    /* Currently the mtk-wifi driver does not support
     * single-wiphy multi-radio. If it does, it will require
     * extra logic here.
     *
     * The scan results might need weeding out entries from
     * "sibling radios" to satisfy osw phy=radio=band
     * mapping. See osw_drv_nl80211 itself for an example
     * how this could look like.
     */
    const bool multi_radio = phy->num_radios > 1;
    if (WARN_ON(multi_radio)) {
        return;
    }

    const char *phy_name = wiphy_name; /* this is fine because multi_radio == false */
    const char *vif_name = vif->name;

    struct osw_drv *drv = m->drv_nl80211;
    if (drv == NULL) return;

    mtk_scan_dump_req_frm_fetcher_t *f = mtk_scan_dump_req_frm_fetcher(NULL, vif_name);
    while (mtk_scan_dump_req_frm_fetcher_run(f) == false) {}

    uint32_t bss_count = mtk_scan_dump_req_frm_fetcher_bss_count(f);
    LOGT(LOG_PREFIX_VIF(phy_name, vif_name, "report bss: bss_count=%u", bss_count));
    for (uint32_t i = 0; i < bss_count; i++) {
        const os_macaddr_t bssid_raw = mtk_scan_dump_req_frm_fetcher_bssid(f, i);
        struct osw_hwaddr bssid;
        memcpy(bssid.octet, bssid_raw.addr, sizeof(bssid.octet));
        const char *ssid = mtk_scan_dump_req_frm_fetcher_ssid(f, i);
        const uint8_t ssid_len = mtk_scan_dump_req_frm_fetcher_ssid_len(f, i);
        const uint32_t channel = mtk_scan_dump_req_frm_fetcher_channel(f, i);
        const int freq_mhz = osw_plat_cfg80211_get_freq_mhz(channel, phy_name);
        const char *chan_width_str = mtk_scan_dump_req_frm_fetcher_chan_width_str(f, i);
        const uint32_t chan_width_mhz = osw_plat_cfg80211_mtk_decode_chan_width(chan_width_str);
        const int32_t rssi_dbm = mtk_scan_dump_req_frm_fetcher_rssi_dbm(f, i);
        const int32_t noise_dbm = osw_channel_nf_20mhz_fixup(0);
        const uint32_t snr_db = (rssi_dbm >= noise_dbm ? (rssi_dbm - noise_dbm) : 0);
        const uint8_t *beacon_ies = mtk_scan_dump_req_frm_fetcher_beacon_ies(f, i);
        const uint32_t beacon_ies_len = mtk_scan_dump_req_frm_fetcher_beacon_ies_len(f, i);

        /* Create tlv and report it */
        struct osw_tlv t;
        MEMZERO(t);

        const size_t off = osw_tlv_put_nested(&t, OSW_STATS_BSS_SCAN);
        osw_tlv_put_string(&t, OSW_STATS_BSS_SCAN_PHY_NAME, phy_name);
        osw_tlv_put_hwaddr(&t, OSW_STATS_BSS_SCAN_MAC_ADDRESS, &bssid);
        osw_tlv_put_u32(&t, OSW_STATS_BSS_SCAN_FREQ_MHZ, freq_mhz);
        if (ssid) osw_tlv_put_buf(&t, OSW_STATS_BSS_SCAN_SSID, ssid, ssid_len);
        if (chan_width_str) osw_tlv_put_u32(&t, OSW_STATS_BSS_SCAN_WIDTH_MHZ, chan_width_mhz);
        osw_tlv_put_u32(&t, OSW_STATS_BSS_SCAN_SNR_DB, snr_db);
        if (beacon_ies) osw_tlv_put_buf(&t, OSW_STATS_BSS_SCAN_IES, beacon_ies, beacon_ies_len);
        osw_tlv_end_nested(&t, off);

        osw_drv_report_stats(drv, &t);
        osw_tlv_fini(&t);

        LOGT(LOG_PREFIX_VIF(
                phy_name,
                vif_name,
                "report bss:"
                " bssid=" OSW_HWADDR_FMT
                " ssid=%s"
                " freq_mhz=%dMHz"
                " chan_width_mhz=%dMHz"
                " snr=%ddB"
                " beacon_ies_len=%d",
                OSW_HWADDR_ARG(&bssid),
                ssid ? ssid : "<null>",
                freq_mhz,
                chan_width_mhz,
                snr_db,
                beacon_ies_len));
    }
    mtk_scan_dump_req_frm_fetcher_drop(&f);
}

static void
osw_plat_cfg80211_pre_request_stats_bss_scan_each_phy(
        const struct nl_80211_phy *phy,
        void *priv)
{
    struct osw_plat_cfg80211 *m = priv;
    struct nl_80211 *nl = m->nl_ops->get_nl_80211_fn(m->nl_ops);

    if (osw_plat_cfg80211_needs_scan_dump(phy->name)) {
        struct osw_plat_cfg80211_find_up_vif result = {
            .nl = nl,
            .vif = NULL, /* borrowed ref */
        };
        nl_80211_vif_each(
                nl,
                &phy->wiphy,
                osw_plat_cfg80211_pre_request_stats_bss_scan_each_vif, &result);

        if (result.vif != NULL) {
            osw_plat_cfg80211_report_bss(nl, phy, result.vif, m);
        }
    }
}

static void
osw_plat_cfg80211_pre_request_stats_bss_scan(struct osw_plat_cfg80211 *m)
{
    struct nl_80211 *nl = m->nl_ops->get_nl_80211_fn(m->nl_ops);
    nl_80211_phy_each(
            nl,
            osw_plat_cfg80211_pre_request_stats_bss_scan_each_phy,
            m);
}

static void
osw_plat_cfg80211_pre_request_stats_cb(
        struct osw_drv_nl80211_hook *hook,
        unsigned int stats_mask,
        void *priv)
{
    struct osw_plat_cfg80211 *m = priv;

    if (stats_mask & (1 << OSW_STATS_BSS_SCAN)) {
        /* FIXME: This may end up needing to be done in
         * osw_drv_nl80211 on best-effort basis, one way or
         * another. For now this is here. It may turn out
         * this isn't really necessary once we get driver(s)
         * fixed.
         */
        osw_plat_cfg80211_pre_request_stats_bss_scan(m);
    }
}

static void
osw_plat_cfg80211_drv_added_cb(
        struct osw_state_observer *obs,
        struct osw_drv *drv)
{
    struct osw_plat_cfg80211 *m = container_of(obs, struct osw_plat_cfg80211, state_obs);
    const struct osw_drv_ops *ops = osw_drv_get_ops(drv);
    const char *drv_name = ops->name;
    const bool is_nl80211 = (strstr(drv_name, "nl80211") != NULL);
    const bool is_not_nl80211 = !is_nl80211;

    if (is_not_nl80211) return;

    /* Knowing the osw_drv pointer of nl80211 makes it
     * possible to inject / supplement extra events as if
     * the nl80211 driver did it. For example probe_req
     * reports, channel switch changes, DFS events -- any
     * event that may be unavailable in the vendor's vanilla
     * nl80211 behavior.
     */
    m->drv_nl80211 = drv;

    LOGI(LOG_PREFIX("bound to nl80211"));
}

static void
osw_plat_cfg80211_drv_removed_cb(
        struct osw_state_observer *obs,
        struct osw_drv *drv)
{
    struct osw_plat_cfg80211 *m = container_of(obs, struct osw_plat_cfg80211, state_obs);
    const bool is_not_nl80211 = (m->drv_nl80211 != drv);

    if (is_not_nl80211) return;

    m->drv_nl80211 = NULL;
    LOGI(LOG_PREFIX("unbound from nl80211"));
}

static void
osw_plat_cfg80211_phy_added_cb(
        struct osw_state_observer *obs,
        const struct osw_state_phy_info *phy)
{
    struct osw_plat_cfg80211 *m = container_of(obs, struct osw_plat_cfg80211, state_obs);
    const char *phy_name = phy->phy_name;
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
    LOGI(LOG_PREFIX_PHY(phy_name, "drv_id: %s", osw_plat_cfg80211_drv_id_to_cstr(osw_plat_cfg80211_drv_id_get(wiphy_name))));
}

static void
osw_plat_cfg80211_init(struct osw_plat_cfg80211 *m)
{
    const struct osw_state_observer obs = {
        .name = __FILE__,
        .drv_added_fn = osw_plat_cfg80211_drv_added_cb,
        .drv_removed_fn = osw_plat_cfg80211_drv_removed_cb,
        .phy_added_fn = osw_plat_cfg80211_phy_added_cb,
    };
    m->state_obs = obs;
}

static void
osw_plat_cfg80211_fix_phy_state_enabled(struct osw_plat_cfg80211 *m,
                                        const char *phy_name,
                                        struct osw_drv_phy_state *state)
{
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
    const char *radio_vif = osw_plat_cfg80211_wiphy_to_special_vif(wiphy_name);
    if (radio_vif != NULL) {
        bool up = false;
        const bool ok = os_nif_is_up(radio_vif, &up);
        state->enabled = (ok && up);
    }
}

struct osw_plat_cfg80211_update_dfs_context {
    struct osw_drv_phy_state *state;
    const struct nl_80211_phy *phy;
    const char *phy_name;
    int radio_index;
};

static void
osw_plat_cfg80211_update_dfs_status_cb(const struct nl_80211_vif *vif, void *priv)
{
    struct osw_plat_cfg80211_update_dfs_context *ctx = priv;
    const struct nl_80211_phy *phy = ctx->phy;
    const bool multi_radio = phy->num_radios > 1;
    if (multi_radio) {
        if (WARN_ON(ctx->radio_index < 0)) return;

        const int vif_radio_mask = vif->radio_mask;
        const int vif_radios = __builtin_popcount(vif_radio_mask);
        if (WARN_ON(vif_radios != 1)) return;

        const int phy_radio_mask = 1 << ctx->radio_index;
        const bool vif_on_other_radio = (vif_radio_mask & phy_radio_mask) == 0;
        if (vif_on_other_radio) return;

        /* The VIF in question is bound to a single Radio,
         * and it matches the Radio we're iterating against
         * now.
         */
    }

    const char *phy_name = ctx->phy_name;
    const char *vif_name = vif->name;
    struct osw_drv_phy_state *state = ctx->state;

    osw_plat_cfg80211_update_dfs_status(phy_name, vif_name, state);
}

static void
osw_plat_cfg80211_fix_phy_state_atf_enabled(struct osw_plat_cfg80211 *m, const char *phy_name, struct osw_drv_phy_state *state)
{
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);

    if (osw_plat_cfg80211_has_mwctl(wiphy_name)) {
        state->atf_enabled = osw_plat_cfg80211_mtk_get_atf_enabled(phy_name);
    }
}

static bool
osw_plat_cfg80211_binary_has_keyword(const char *binary, const char *keyword)
{
    const char *path = strexa("which", binary);
    if (WARN_ON(path == NULL)) return false;
    return (strexa("grep", "-qF", keyword, path) != NULL);
}

static void
osw_plat_cfg80211_fix_phy_rsno(const struct osw_plat_cfg80211 *m,
                               struct osw_drv_phy_state *state)
{
    if (m->rsno_supported) {
        state->rsno_supported = true;
    }
}

static void
osw_plat_cfg80211_fix_phy_state_cb(struct osw_drv_nl80211_hook *hook,
                                   const char *phy_name,
                                   struct osw_drv_phy_state *state,
                                   void *priv)
{
    struct osw_plat_cfg80211 *m = priv;
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
    const int radio_index = osw_plat_cfg80211_phy_name_to_radio_index(m, phy_name);

    if (osw_plat_cfg80211_drv_id_is_unknown(wiphy_name)) return;

    struct nl_80211 *nl = m->nl_ops->get_nl_80211_fn(m->nl_ops);
    const struct nl_80211_phy *phy = nl_80211_phy_by_name(nl, wiphy_name);
    if (nl != NULL && phy != NULL) {
        struct osw_plat_cfg80211_update_dfs_context ctx = {
            .state = state,
            .phy_name = phy_name,
            .phy = phy,
            .radio_index = radio_index,
        };
        nl_80211_vif_each(nl,
                          &phy->wiphy,
                          osw_plat_cfg80211_update_dfs_status_cb,
                          &ctx);
    }

    /* WR: MT76 doesn't support RFKILL, the RFKILL from cloud
     * also remove all the VIFs which means radio disabled can
     * be dummy, copy phy_conf->enabled to state.
     */
    const bool *phy_enabled = NULL;

    phy_enabled = ow_conf_phy_get_enabled(phy_name);
    if (phy_enabled)
        state->enabled = *phy_enabled;

    osw_plat_cfg80211_fix_phy_state_enabled(m, phy_name, state);
    osw_plat_cfg80211_fix_phy_state_atf_enabled(m, phy_name, state);
    osw_plat_cfg80211_fix_phy_rsno(m, state);
}

static void
osw_plat_cfg80211_fix_vif_ap_vlan_addrs(struct osw_plat_cfg80211 *m,
                                        const char *phy_name,
                                        const char *vif_name,
                                        struct osw_drv_vif_state *state)
{
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
    char *stalist = strexa("iwinfo", vif_name, "assoclist");
    char *line;
    const char *macstr;

    if (osw_plat_cfg80211_drv_id_is_unknown(wiphy_name)) return;

    while ((line = strsep(&stalist, "\r\n"))) {
        if (line[0] == ' ')
            continue;

        macstr = strtok(line, " ");

        if (!macstr)
            continue;

        struct osw_hwaddr sta_addr;
        const bool mac_is_not_valid = (osw_hwaddr_from_cstr(macstr, &sta_addr) == false);
        if (mac_is_not_valid) return;

        struct osw_drv_vif_state_ap_vlan *ap_vlan = &state->u.ap_vlan;
        osw_hwaddr_list_append(&ap_vlan->sta_addrs, &sta_addr);
        return;
    }
}

static void
osw_plat_logan_fix_vif_ap_acl_policy(const char *phy_name,
                                   const char *vif_name,
                                   struct osw_drv_vif_state *state)
{
    struct osw_drv_vif_state_ap *ap = &state->u.ap;

    const char *buf = strexa("mwctl", "dev", vif_name, "acl", "show_all");

    if (WARN_ON(buf == NULL)) return;

    if (strstr(buf, "policy=0") != NULL) {
        ap->acl_policy = OSW_ACL_NONE;
    }
    if (strstr(buf, "policy=1") != NULL) {
        ap->acl_policy = OSW_ACL_ALLOW_LIST;
    }
    if (strstr(buf, "policy=2") != NULL) {
        ap->acl_policy = OSW_ACL_DENY_LIST;
    }
}

static void
osw_plat_logan_fix_vif_ap_acl(const char *phy_name,
                            const char *vif_name,
                            struct osw_drv_vif_state *state)
{
    struct osw_hwaddr_list *acl = &state->u.ap.acl;

    /*  root@opensync:/# mwctl dev ra1 acl show_all
     *  policy=1
     *  18:6a:81:ff:d4:55
     *  60:57:47:f6:e4:74
     *  root@opensync:/# */
    char *buf = strexa("mwctl", "dev", vif_name, "acl", "show_all");
    if (WARN_ON(acl == NULL)) return;
    if (WARN_ON(buf == NULL)) return;

    const char *word;
    while ((word = strsep(&buf, " \r\n")) != NULL) {
        struct osw_hwaddr mac;
        const bool valid = osw_hwaddr_from_cstr(word, &mac);
        if (valid) {
            const size_t i = acl->count;
            acl->count++;
            const size_t new_size = (acl->count * sizeof(*acl->list));
            acl->list = REALLOC(acl->list, new_size);
            acl->list[i] = mac;
        }
    }
}

static mtk_ap_mld_info_fetcher_t *
osw_plat_cfg80211_mtk_vif_to_mld_try(const char *vif_name, const bool single_ml_link)
{
    mtk_ap_mld_info_fetcher_t *f = mtk_ap_mld_info_fetcher(NULL, vif_name, single_ml_link);
    while (mtk_ap_mld_info_fetcher_run(f) == false) {}
    const struct mtk_ap_mld_info *mld = mtk_ap_mld_info_fetcher_get(f);
    if (mld != NULL) return f;
    mtk_ap_mld_info_fetcher_drop(&f);
    return NULL;
}

static mtk_ap_mld_info_fetcher_t *
osw_plat_cfg80211_mtk_vif_to_mld(const char *vif_name)
{
    static mtk_ap_mld_info_fetcher_t *f;

    f = osw_plat_cfg80211_mtk_vif_to_mld_try(vif_name, true);
    if (mtk_ap_mld_info_fetcher_get(f) != NULL) return f;
    mtk_ap_mld_info_fetcher_drop(&f);

    f = osw_plat_cfg80211_mtk_vif_to_mld_try(vif_name, false);
    if (mtk_ap_mld_info_fetcher_get(f) != NULL) return f;
    mtk_ap_mld_info_fetcher_drop(&f);

    return NULL;
}

static void
osw_plat_cfg80211_mtk_fix_ap_mld_addr(
        const char *phy_name,
        const char *vif_name,
        struct osw_drv_vif_state *state)
{
    mtk_ap_mld_info_fetcher_t *f = osw_plat_cfg80211_mtk_vif_to_mld(vif_name);
    const struct mtk_ap_mld_info *mld = mtk_ap_mld_info_fetcher_get(f);
    if (mld != NULL)
    {
        const size_t len = sizeof(mld->mld_addr.addr);
        memcpy(state->u.ap.mld.addr.octet, mld->mld_addr.addr, len);
    }
    mtk_ap_mld_info_fetcher_drop(&f);
}

static void osw_plat_logan_fix_vif_airtime_precedence(const char *phy_name,
                                                      const char *vif_name,
                                                      struct osw_drv_vif_state *state)
{
    enum osw_airtime_precedence precedence = osw_plat_cfg80211_mtk_atf_get_vif_precedence(phy_name, vif_name);
    state->u.ap.airtime_precedence = precedence;
}

static void
osw_plat_cfg80211_fix_vif_state_cb(
        struct osw_drv_nl80211_hook *hook,
        const char *phy_name,
        const char *vif_name,
        struct osw_drv_vif_state *state,
        void *priv)
{
    struct osw_plat_cfg80211 *m = priv;
    struct osw_drv_vif_sta_network *snet;
    struct osw_drv_vif_state_sta *ssta = &state->u.sta;
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);

    if (osw_plat_cfg80211_drv_id_is_unknown(wiphy_name)) return;

    switch (state->vif_type) {
        case OSW_VIF_UNDEFINED:
            break;
        case OSW_VIF_AP:
            if (osw_plat_cfg80211_has_mwctl(wiphy_name)) {
                osw_plat_logan_fix_vif_ap_acl_policy(phy_name, vif_name, state);
                osw_plat_logan_fix_vif_ap_acl(phy_name, vif_name, state);
                osw_plat_logan_fix_vif_airtime_precedence(phy_name, vif_name, state);
                osw_plat_logan_fix_vif_mbo_oce(vif_name, state);
            }
            osw_plat_cfg80211_mtk_fix_ap_mld_addr(phy_name, vif_name, state);
            break;
        case OSW_VIF_AP_VLAN:
            osw_plat_cfg80211_fix_vif_ap_vlan_addrs(m, phy_name, vif_name, state);
            break;
        case OSW_VIF_STA:
            if (ssta->link.status == OSW_DRV_VIF_STATE_STA_LINK_CONNECTED) {
                for (snet = ssta->network; snet != NULL; snet = snet->next) {
                    if (memcmp(&snet->ssid, &ssta->link.ssid, sizeof(snet->ssid)) == 0) {
                        /* mirror multi_ap state from networks */
                        ssta->link.multi_ap = snet->multi_ap;
                        break;
                    }
                }
            }
            break;
    }
}

static void
osw_plat_cfg80211_mtk_fix_sta_mld_addr(const char *phy_name,
                                       const char *vif_name,
                                       const struct osw_hwaddr *sta_addr,
                                       struct osw_drv_sta_state *state)
{
    mtk_ap_mld_info_fetcher_t *f = osw_plat_cfg80211_mtk_vif_to_mld(vif_name);
    const struct mtk_ap_mld_info *mld = mtk_ap_mld_info_fetcher_get(f);
    if (mld != NULL)
    {
        os_macaddr_t mac;
        memcpy(&mac.addr, sta_addr->octet, sizeof(sta_addr->octet));
        mtk_sta_mld_info_fetcher_t *sf = mtk_sta_mld_info_fetcher(NULL, vif_name, mld->group_id, &mac);
        while (mtk_sta_mld_info_fetcher_run(sf) == false) {}
        const struct mtk_sta_mld_info *sta = mtk_sta_mld_info_fetcher_get(sf);
        if (sta != NULL)
        {
            const size_t len = sizeof(sta->mld_addr.addr);
            memcpy(state->mld_addr.octet, sta->mld_addr.addr, len);
        }
        mtk_sta_mld_info_fetcher_drop(&sf);
    }
    mtk_ap_mld_info_fetcher_drop(&f);
}

static void
osw_plat_cfg80211_fix_sta_state_cb(struct osw_drv_nl80211_hook *hook,
                                   const char *phy_name,
                                   const char *vif_name,
                                   const struct osw_hwaddr *sta_addr,
                                   struct osw_drv_sta_state *state,
                                   void *priv)
{
    osw_plat_cfg80211_mtk_fix_sta_mld_addr(phy_name, vif_name, sta_addr, state);
}

static struct osw_drv_phy_config *
osw_plat_cfg80211_drv_conf_lookup_phy_config(
        const char *phy_name,
        struct osw_drv_conf *drv_conf)
{
    size_t i;

    if (!drv_conf) return NULL;

    for (i = 0; i < drv_conf->n_phy_list; i++) {
        struct osw_drv_phy_config *phy_conf = &drv_conf->phy_list[i];

        if (strcmp(phy_conf->phy_name, phy_name) == 0) {
            return phy_conf;
        }
    }

    return NULL;
}

static struct osw_drv_vif_config_ap *
osw_plat_cfg80211_phy_conf_lookup_ap_config(
        const char *vif_name,
        struct osw_drv_phy_config *phy_conf)
{
    size_t i;

    if (!phy_conf) return NULL;

    for (i = 0; i < phy_conf->vif_list.count; i++) {
        struct osw_drv_vif_config *vif_conf = &phy_conf->vif_list.list[i];

        if (strcmp(vif_conf->vif_name, vif_name) == 0 &&
            vif_conf->vif_type == OSW_VIF_AP)
            return &vif_conf->u.ap;
    }

    return NULL;
}

static void
osw_plat_cfg80211_ap_conf_mutate_mcast2ucast(
        struct osw_drv_vif_config_ap *ap_conf,
        struct osw_hostap_conf_ap_config *hapd_conf)
{
    OSW_HOSTAP_CONF_SET_VAL(hapd_conf->multicast_to_unicast, ap_conf->mcast2ucast);
}

static void
osw_plat_cfg80211_ap_conf_mutate_mtk(
        struct osw_drv_vif_config_ap *ap_conf,
        struct osw_hostap_conf_ap_config *hapd_conf)
{
    enum osw_band band = osw_freq_to_band(ap_conf->channel.control_freq_mhz);
    enum osw_channel_width width = ap_conf->channel.width;

    /* set htcaps for 2.4G and 5G ap config */
    if (ap_conf->mode.ht_enabled) {
        if ((band == OSW_BAND_2GHZ) || (band == OSW_BAND_5GHZ)) {
            STRSCAT(hapd_conf->ht_capab, "[LDPC][TX-STBC][RX-STBC1]");
            if (width == OSW_CHANNEL_20MHZ)
                STRSCAT(hapd_conf->ht_capab, "[SHORT-GI-20]");
            else if (width == OSW_CHANNEL_40MHZ)
                STRSCAT(hapd_conf->ht_capab, "[SHORT-GI-40]");
        }
    }

    /* set vhtcaps for 5G */
    if (ap_conf->mode.vht_enabled) {
        if (band == OSW_BAND_5GHZ) {
            OSW_HOSTAP_CONF_SET_BUF(hapd_conf->vht_capab, "");
            STRSCAT(hapd_conf->vht_capab, "[RXLDPC][TX-STBC-2BY1][RX-STBC-1][MAX-A-MPDU-LEN-EXP7]");
            if (width == OSW_CHANNEL_80MHZ)
                STRSCAT(hapd_conf->vht_capab, "[SHORT-GI-80][VHT80]");
            else if (width == OSW_CHANNEL_160MHZ)
                STRSCAT(hapd_conf->vht_capab, "[SHORT-GI-160][VHT160]");
        }
    }

    size_t len = sizeof(hapd_conf->extra_buf);
    char *buf = hapd_conf->extra_buf;

    if (band == OSW_BAND_6GHZ) {
        csnprintf(&buf, &len, "fils_discovery_max_interval=20\n");
    }

    if (ap_conf->mode.he_enabled) {
        csnprintf(&buf, &len, "he_su_beamformer=1\n");
    }

    csnprintf(&buf, &len, "tx_queue_data2_burst=5.9\n");
}

static void
osw_plat_cfg80211_hostap_conf_mutate_cb(
        struct osw_hostap_hook *hook,
        const char *phy_name,
        const char *vif_name,
        struct osw_drv_conf *drv_conf,
        struct osw_hostap_conf_ap_config *hapd_conf,
        void *priv)
{
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(priv, phy_name);
    if (osw_plat_cfg80211_drv_id_is_unknown(wiphy_name)) return;

    struct osw_drv_phy_config *phy_conf = osw_plat_cfg80211_drv_conf_lookup_phy_config(phy_name, drv_conf);
    struct osw_drv_vif_config_ap *ap_conf = osw_plat_cfg80211_phy_conf_lookup_ap_config(vif_name, phy_conf);

    if (phy_conf == NULL) return;
    if (ap_conf == NULL) return;

    /* noscan is required for supporting HT40 in OpenWrt hostapd */
    OSW_HOSTAP_CONF_SET_VAL(hapd_conf->noscan, 1);
    OSW_HOSTAP_CONF_SET_VAL(hapd_conf->use_driver_iface_addr, 1);

    if (osw_plat_cfg80211_drv_id_get(wiphy_name) == OSW_PLAT_CFG80211_DRV_ID_MTK_WIFI) {
        /* HW sends probe response with mtk wifi driver */
        OSW_HOSTAP_CONF_SET_VAL(hapd_conf->send_probe_response, 0);
    } else {
        OSW_HOSTAP_CONF_SET_VAL(hapd_conf->send_probe_response, 1);
    }

    osw_plat_cfg80211_ap_conf_mutate_mcast2ucast(ap_conf, hapd_conf);

    if (osw_plat_cfg80211_drv_id_get(wiphy_name) == OSW_PLAT_CFG80211_DRV_ID_MT76) {
        osw_plat_cfg80211_ap_conf_mutate_mtk(ap_conf, hapd_conf);
    }
}

static void
osw_plat_cfg80211_sta_conf_mutate_cb(
        struct osw_hostap_hook *hook,
        const char *phy_name,
        const char *vif_name,
        struct osw_drv_conf *drv_conf,
        struct osw_hostap_conf_sta_config *wpas_conf,
        void *priv)
{
    struct osw_plat_cfg80211 *m = priv;

    if (m->wpas_has_rsn_overriding == false) {
        OSW_HOSTAP_CONF_UNSET(wpas_conf->global.rsn_overriding);
    }
}

static void
osw_plat_cfg80211_invalidate_all_sta_links(struct osw_drv *drv,
                                           const char *vif_name,
                                           const struct osw_hwaddr *sta_addr)
{
    mtk_ap_mld_info_fetcher_t *f = osw_plat_cfg80211_mtk_vif_to_mld(vif_name);
    const struct mtk_ap_mld_info *mld = mtk_ap_mld_info_fetcher_get(f);
    if (mld != NULL) {
        os_macaddr_t mac;
        memcpy(&mac.addr, sta_addr->octet, sizeof(sta_addr->octet));
        mtk_sta_mld_info_fetcher_t *sf = mtk_sta_mld_info_fetcher(NULL, vif_name, mld->group_id, &mac);
        while (mtk_sta_mld_info_fetcher_run(sf) == false) {}
        const struct mtk_sta_mld_info *sta = mtk_sta_mld_info_fetcher_get(sf);
        if (sta != NULL) {
            size_t i;
            for (i = 0; i < ARRAY_SIZE(sta->links); i++) {
                if (sta->links[i].valid) {
                    struct osw_hwaddr link_sta_addr;
                    struct osw_hwaddr link_bssid;
                    const size_t len = sizeof(link_sta_addr.octet);
                    memcpy(link_sta_addr.octet, sta->links[i].link_addr.addr, len);
                    memcpy(link_bssid.octet, sta->links[i].link_bssid.addr, len);
                    const struct osw_state_vif_info *link_vif_info = osw_state_vif_lookup_by_mac_addr(&link_bssid);
                    if (link_vif_info != NULL) {
                        const char *link_vif_name = link_vif_info->vif_name;
                        const char *link_phy_name = link_vif_info->phy->phy_name;
                        osw_drv_report_sta_changed(drv, link_phy_name, link_vif_name, &link_sta_addr);
                    }
                }
            }
        }
        mtk_sta_mld_info_fetcher_drop(&sf);
    }
    mtk_ap_mld_info_fetcher_drop(&f);
}

static void
osw_plat_cfg80211_hostap_event_cb(
        struct osw_hostap_hook *hook,
        const char *phy_name,
        const char *vif_name,
        const char *msg,
        size_t msg_len,
        void *priv)
{
    struct osw_plat_cfg80211 *m = priv;
    struct osw_drv *drv = m->drv_nl80211;
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);
    if (drv == NULL) return;
    if (osw_plat_cfg80211_drv_id_is_unknown(wiphy_name)) return;

    char buf[1024];
    STRSCPY_WARN(buf, msg);

    char *p = buf;
    char *event_name = strsep(&p, " ");

    if ((strcmp(event_name, "BSS-TM-RESP") == 0) ||
        (strcmp(event_name, "BEACON-RESP-RX") == 0)) {
        LOGI(LOG_PREFIX_VIF(phy_name, vif_name, "hostap event: %s (len=%zu)", msg, msg_len));
        char *token;
        while ((token = strsep(&p, " ")) != NULL) {
            const char *k = strsep(&token, "=");
            const char *v = strsep(&token, " ");

            if (strcmp(k, "raw") == 0) {
                size_t data_len = strlen(v)/2;
                uint8_t *data = MALLOC(sizeof(uint8_t) * data_len);
                const bool decoded = (hex2bin(v, strlen(v), data, data_len) != -1);

                if (decoded) {
                    const struct osw_drv_vif_frame_rx rx = {
                        .data = data,
                        .len = data_len,
                    };
                    osw_drv_report_vif_frame_rx(drv,
                                                phy_name,
                                                vif_name,
                                                &rx);
                }
                FREE(data);
                break;
            }
        }
    }

    if ((strcmp(event_name, "EAPOL-4WAY-HS-COMPLETED") == 0) ||
        (strcmp(event_name, "AP-STA-CONNECTED") == 0) ||
        (strcmp(event_name, "AP-STA-DISCONNECTED") == 0)) {
        const char *mac = strsep(&p, " ");
        struct osw_hwaddr addr;
        const bool addr_ok = osw_hwaddr_from_cstr(mac, &addr);
        if (addr_ok) {
            osw_plat_cfg80211_invalidate_all_sta_links(drv, vif_name, &addr);
            osw_plat_cfg80211_report_sta_assoc_frm(drv, phy_name, vif_name, &addr);
        }
    }
}

static const char *osw_plat_cfg80211_mtk_vendor_csa_type_string(enum mtk_vendor_events e)
{
    switch (e) {
        case MTK_VENDOR_EVENT_CH_SWITCH_STARTED:
            return "csa started";
        case MTK_VENDOR_EVENT_CH_SWITCH:
            return "csa notify";
        default:
            return NULL;
    }

}
static const char *osw_plat_cfg80211_mtk_vendor_csa_fixup_vif_name(const char *vif_name)
{
    /* OSW drv accepts csa only from station interface
     * replace first interface to station interface name
     * MTK driver does not deliver csa started for station interface */
    if (vif_name == NULL) return NULL;

    if (strcmp(vif_name, "ra0") == 0)
        return "apcli0";
    if (strcmp(vif_name, "rai0") == 0)
        return "apclii0";
    if (strcmp(vif_name, "rax0") == 0)
        return "apclix0";

    return NULL;
}

static void osw_plat_cfg80211_mtk_vendor_event_handle(struct osw_drv *drv,
    struct osw_plat_cfg80211 *m,
    const char *phy_name,
    const char *vif_name,
    struct nlattr *nla_vendor_id,
    struct nlattr *nla_vendor_subcmd,
    struct nlattr *nla_vendor_data)
{
    const char *wiphy_name = osw_plat_cfg80211_phy_name_to_wiphy_name(m, phy_name);

    if (osw_plat_cfg80211_drv_id_get(wiphy_name) != OSW_PLAT_CFG80211_DRV_ID_MTK_WIFI) return;

    const char *sta_name = osw_plat_cfg80211_mtk_vendor_csa_fixup_vif_name(vif_name);
    if (!sta_name) return;

    const struct osw_state_vif_info *info = osw_state_vif_lookup_by_vif_name(sta_name);
    if (!(info && info->drv_state->vif_type == OSW_VIF_STA && info->drv_state->u.sta.link.status == OSW_DRV_VIF_STATE_STA_LINK_CONNECTED))
        return;

    enum mtk_vendor_events event = mtk_event_vendor_command_decode(nla_vendor_id, nla_vendor_subcmd);
    struct mtk_vendor_channel mtk_c = {0};
    bool ok;

    switch (event) {
        case MTK_VENDOR_EVENT_CH_SWITCH_STARTED:
        case MTK_VENDOR_EVENT_CH_SWITCH:
            ok = mtk_vendor_event_parse_channel(nla_vendor_data, &mtk_c);
            if (!ok) return;

            /* FIXME: Currently we parse only what is critical for fixing radio config
             * it would be good to parse more informations */
            struct osw_channel c = {.control_freq_mhz = mtk_c.freq_mhz, .center_freq0_mhz = mtk_c.center1, .center_freq1_mhz = mtk_c.center2 };

            LOGI(LOG_PREFIX_VIF(phy_name, vif_name, " received %s to " OSW_CHANNEL_FMT " cs%" PRIu32 " %s",
                    osw_plat_cfg80211_mtk_vendor_csa_type_string(event),
                    OSW_CHANNEL_ARG(&c),
                    mtk_c.cs_count,
                    mtk_c.block_tx ? "tx blocked" : "tx allowed"));

            if (event == MTK_VENDOR_EVENT_CH_SWITCH_STARTED)
                osw_drv_report_vif_channel_change_advertised(drv, phy_name, sta_name, &c);
            else
                osw_drv_report_vif_channel_change_started(drv, phy_name, sta_name, &c);

            return;
        case MTK_VENDOR_EVENT_UNSUPPORTED:
            LOGD(LOG_PREFIX_VIF(phy_name, vif_name, " received unknown mtk vendor event"));
            return;
    }
}

void
osw_plat_cfg80211_nl_conn_event_cb(struct nl_conn_subscription *sub,
                                   struct nl_msg *msg,
                                   void *priv)
{
    const uint8_t cmd = genlmsg_hdr(nlmsg_hdr(msg))->cmd;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    const int err = genlmsg_parse(nlmsg_hdr(msg), 0, tb, NL80211_ATTR_MAX, NULL);
    if (err) return;

    struct osw_plat_cfg80211 *m = priv;
    struct osw_drv *drv = m->drv_nl80211;
    struct osw_drv_nl80211_ops *nl_ops = m->nl_ops;
    struct nl_80211 *nl = nl_ops->get_nl_80211_fn(nl_ops);
    const struct nl_80211_phy *phy_info = nl_80211_phy_by_nla(nl, tb);
    const struct nl_80211_vif *vif_info = nl_80211_vif_by_nla(nl, tb);
    const char *wiphy_name = phy_info ? phy_info->name : NULL;
    const bool multi_radio = (phy_info && phy_info->num_radios > 1);
    const char *vif_name = vif_info ? vif_info->name : NULL;
    const char *phy_name = multi_radio
                         ? nl_ops->get_phy_name_from_vif_name_fn(nl_ops, vif_name)
                         : wiphy_name;

    /* FIXME: This will need some case-by-case fixes for
     * wiphy-only events that need to be represented, and
     * handled, by the OSW.
     */
    if (phy_name == NULL) {
        LOGI(LOG_PREFIX("multi-radio: received nl80211 event (cmd=%u) but can't infer osw phy, fixme!", cmd));
        return;
    }

    struct nlattr *vendor_id = tb[NL80211_ATTR_VENDOR_ID];
    struct nlattr *vendor_subcmd = tb[NL80211_ATTR_VENDOR_SUBCMD];
    struct nlattr *vendor_data = tb[NL80211_ATTR_VENDOR_DATA];

    switch (cmd) {
        case NL80211_CMD_VENDOR:
            LOGT(LOG_PREFIX_VIF(wiphy_name, vif_name, "received nl80211 vendor event"));
            osw_plat_cfg80211_mtk_vendor_event_handle(drv,
                             m,
                             wiphy_name,
                             vif_name,
                             vendor_id,
                             vendor_subcmd,
                             vendor_data);
            return;
    }
}

static void
osw_plat_cfg80211_start(struct osw_plat_cfg80211 *m)
{
    if (osw_plat_cfg80211_is_disabled()) return;

    static const struct osw_drv_nl80211_hook_ops nl_hook_ops = {
        .fix_phy_state_fn = osw_plat_cfg80211_fix_phy_state_cb,
        .fix_vif_state_fn = osw_plat_cfg80211_fix_vif_state_cb,
        .fix_sta_state_fn = osw_plat_cfg80211_fix_sta_state_cb,
        .pre_request_config_fn = osw_plat_cfg80211_pre_request_config_cb,
        .pre_request_stats_fn = osw_plat_cfg80211_pre_request_stats_cb,
    };

    static const struct osw_hostap_hook_ops hapd_hook_ops = {
        .ap_conf_mutate_fn = osw_plat_cfg80211_hostap_conf_mutate_cb,
        .sta_conf_mutate_fn = osw_plat_cfg80211_sta_conf_mutate_cb,
        .event_fn = osw_plat_cfg80211_hostap_event_cb,
    };

    /* RSNO (RSN Overriding / WPA3-compat) capability detection for MTK.
     * The generic core probe greps wpa_supplicant for the 'rsn_overriding'
     * config token, which this fork does not expose even though the RSNO engine
     * is present and always-on. Detect the engine via a string it does carry,
     * and separately whether the config token is parseable (used later to decide
     * if the STA 'rsn_overriding' line must be stripped).
     */
    m->rsno_supported = osw_plat_cfg80211_binary_has_keyword("wpa_supplicant", "RSNE Override");
    m->wpas_has_rsn_overriding = osw_plat_cfg80211_binary_has_keyword("wpa_supplicant", "rsn_overriding");
    LOGI(LOG_PREFIX("rsno: detection: rsno_supported=%d wpas_has_rsn_overriding=%d",
                    m->rsno_supported, m->wpas_has_rsn_overriding));

    struct ev_loop *loop = OSW_MODULE_LOAD(osw_ev);
    if (loop == NULL) return;

    m->nl_ops = OSW_MODULE_LOAD(osw_drv_nl80211);
    if (m->nl_ops == NULL) return;

    m->nl_hook = m->nl_ops->add_hook_ops_fn(m->nl_ops, &nl_hook_ops, m);
    if (WARN_ON(m->nl_hook == NULL)) return;

    m->hostap = OSW_MODULE_LOAD(osw_hostap);
    m->hostap_hook = osw_hostap_hook_alloc(m->hostap, &hapd_hook_ops, m);
    if (WARN_ON(m->hostap_hook == NULL)) return;

    osw_state_register_observer(&m->state_obs);

    struct osw_drv_nl80211_ops *nl_ops = m->nl_ops;
    struct nl_80211 *nl = nl_ops->get_nl_80211_fn(nl_ops);
    m->nl_conn = nl_80211_get_conn(nl);
    m->nl_conn_sub = nl_conn_subscription_alloc();
    if (WARN_ON(m->nl_conn_sub == NULL)) return;
    nl_conn_subscription_set_event_fn(m->nl_conn_sub, osw_plat_cfg80211_nl_conn_event_cb, m);
    nl_conn_subscription_start(m->nl_conn_sub, m->nl_conn);
}

static struct osw_plat_cfg80211 g_osw_plat_cfg80211;

OSW_MODULE(osw_plat_cfg80211)
{
    struct osw_plat_cfg80211 *m = &g_osw_plat_cfg80211;
    osw_plat_cfg80211_init(m);
    osw_plat_cfg80211_start(m);
    return m;
}
