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

#include <log.h>
#include <mtk_ap_bss_info.h>
#include <osw_drv.h>
#include <osw_types.h>

#define LOG_PREFIX_LOGAN_MBO_OCE(fmt, ...) LOG_PREFIX("logan: mbo_oce: " fmt, ##__VA_ARGS__)
#define LOG_PREFIX_LOGAN_MBO_OCE_VIF(vif_name, fmt, ...) LOG_PREFIX_LOGAN_MBO_OCE("%s: " fmt, vif_name, ##__VA_ARGS__)

/*
 * MBO / OCE / per-BSS station limit on mt_wifi
 *
 * mt_wifi sets WIPHY_FLAG_HAVE_AP_SME and is built with
 * -DDISABLE_HOSTAPD_BEACON -DDISABLE_HOSTAPD_PROBE_RESP, so it answers
 * Association Requests and builds beacons, probe responses and association
 * responses itself. None of this can be driven through hostapd:
 *
 *  - hostapd's oce= is gated on WPA_DRIVER_FLAGS_OCE_AP, which only the QCA
 *    vendor path ever sets.
 *  - hostapd's rssi_reject_assoc_rssi and max_num_sta checks run inside
 *    hostapd's own Association Request handler, which this driver bypasses.
 *  - hostapd's mbo=1 only reached the driver as a side effect of the MBO IE
 *    turning up in the beacon tail, and the driver then echoed that IE
 *    verbatim, which suppressed its own OCE attributes.
 *
 * So everything goes straight to the driver over
 * MTK_NL80211_VENDOR_SUBCMD_{SET,GET}_AP_BSS, per VIF. hostapd must not be
 * configured with mbo=1 on this driver; the patched driver ignores it.
 *
 * All of these live in the driver's per-BSS ApCfg.MBSSID[] and survive
 * hostapd BSS restarts and netdev down/up, so they only need to be pushed
 * when they actually change. A driver reload loses them, but that implies
 * an OWM restart too, after which confsync does a full resync anyway.
 *
 * A value the driver cannot represent is not applied. It is reported and
 * left out, so the rest of the request still goes through. Adjusting it
 * instead would only hide the error: the value read back would differ from
 * the one requested, and confsync would keep asking for it regardless.
 */

static void osw_plat_logan_mbo_oce_apply(const char *vif_name, const struct mtk_ap_bss_cfg *cfg)
{
    mtk_ap_bss_info_t *s = mtk_ap_bss_info_setter(NULL, vif_name, cfg);
    while (mtk_ap_bss_info_setter_run(s) == false)
    {
    }
    if (mtk_ap_bss_info_setter_ok(s) == false)
    {
        LOGW(LOG_PREFIX_LOGAN_MBO_OCE_VIF(vif_name, "failed to apply"));
    }
    mtk_ap_bss_info_drop(&s);
}

static void osw_plat_logan_conf_vif_mbo_oce_rssi_thres(
        const char *vif_name,
        const struct osw_drv_vif_config_ap *ap,
        struct mtk_ap_bss_cfg *cfg)
{
    if (ap->oce_min_rssi_dbm_changed == false && ap->oce_min_rssi_enable_changed == false) return;

    /* The driver keeps a single threshold in which 0 means disabled, so an
     * enabled threshold of 0 dBm has no representation at all.
     */
    const int dbm = ap->oce_min_rssi_enable ? ap->oce_min_rssi_dbm : 0;
    const bool enabled_at_zero = ap->oce_min_rssi_enable && (dbm == 0);

    if (enabled_at_zero || mtk_ap_bss_cfg_rssi_thres_is_valid(dbm) == false)
    {
        LOGW(LOG_PREFIX_LOGAN_MBO_OCE_VIF(
                vif_name,
                "oce_min_rssi_dbm: %d: not applied, driver accepts %d..%d",
                dbm,
                MTK_AP_BSS_CFG_RSSI_THRES_DBM_MIN,
                MTK_AP_BSS_CFG_RSSI_THRES_DBM_MAX));
        return;
    }

    cfg->rssi_thres_valid = true;
    cfg->rssi_thres_dbm = dbm;
}

static void osw_plat_logan_conf_vif_mbo_oce_retry_delay(
        const char *vif_name,
        const struct osw_drv_vif_config_ap *ap,
        struct mtk_ap_bss_cfg *cfg)
{
    if (ap->oce_retry_delay_sec_changed == false) return;

    if (mtk_ap_bss_cfg_retry_delay_is_valid(ap->oce_retry_delay_sec) == false)
    {
        LOGW(LOG_PREFIX_LOGAN_MBO_OCE_VIF(
                vif_name,
                "oce_retry_delay_sec: %d: not applied, driver accepts 0..%d",
                ap->oce_retry_delay_sec,
                MTK_AP_BSS_CFG_RETRY_DELAY_SEC_MAX));
        return;
    }

    cfg->retry_delay_valid = true;
    cfg->retry_delay_sec = ap->oce_retry_delay_sec;
}

static void osw_plat_logan_conf_vif_mbo_oce_max_sta(
        const char *vif_name,
        const struct osw_drv_vif_config_ap *ap,
        struct mtk_ap_bss_cfg *cfg)
{
    if (ap->max_sta_changed == false) return;

    if (mtk_ap_bss_cfg_max_sta_is_valid(ap->max_sta) == false)
    {
        LOGW(LOG_PREFIX_LOGAN_MBO_OCE_VIF(
                vif_name,
                "max_sta: %d: not applied, driver accepts 0..%d",
                ap->max_sta,
                MTK_AP_BSS_CFG_MAX_STA_MAX));
        return;
    }

    cfg->max_sta_valid = true;
    cfg->max_sta = ap->max_sta;
}

static void osw_plat_logan_conf_vif_mbo_oce(struct osw_drv_vif_config *vif)
{
    struct osw_drv_vif_config_ap *ap = &vif->u.ap;
    const char *vif_name = vif->vif_name;
    struct mtk_ap_bss_cfg cfg = {0};

    if (ap->mbo_changed)
    {
        cfg.mbo_valid = true;
        cfg.mbo = ap->mbo;
    }

    if (ap->oce_changed)
    {
        cfg.oce_valid = true;
        cfg.oce = ap->oce;
    }

    /* osw_confsync only recomputes oce_min_rssi_* and oce_retry_delay_sec
     * while OCE is on, so turning OCE off would otherwise leave the driver
     * still rejecting weak clients - just without the OCE attribute that
     * explains why. Clear both explicitly instead of taking them from the
     * configuration.
     */
    const bool oce_turned_off = ap->oce_changed && (ap->oce == false);
    if (oce_turned_off)
    {
        cfg.rssi_thres_valid = true;
        cfg.rssi_thres_dbm = 0;
        cfg.retry_delay_valid = true;
        cfg.retry_delay_sec = 0;
    }
    else
    {
        osw_plat_logan_conf_vif_mbo_oce_rssi_thres(vif_name, ap, &cfg);
        osw_plat_logan_conf_vif_mbo_oce_retry_delay(vif_name, ap, &cfg);
    }

    osw_plat_logan_conf_vif_mbo_oce_max_sta(vif_name, ap, &cfg);

    const bool nothing_to_do =
            !cfg.mbo_valid && !cfg.oce_valid && !cfg.rssi_thres_valid && !cfg.retry_delay_valid && !cfg.max_sta_valid;
    if (nothing_to_do) return;

    LOGI(LOG_PREFIX_LOGAN_MBO_OCE_VIF(
            vif_name,
            "setting:%s%s%s%s%s mbo=%d oce=%d rssi_thres=%d retry_delay=%d max_sta=%d",
            cfg.mbo_valid ? " mbo" : "",
            cfg.oce_valid ? " oce" : "",
            cfg.rssi_thres_valid ? " rssi_thres" : "",
            cfg.retry_delay_valid ? " retry_delay" : "",
            cfg.max_sta_valid ? " max_sta" : "",
            cfg.mbo,
            cfg.oce,
            cfg.rssi_thres_dbm,
            cfg.retry_delay_sec,
            cfg.max_sta));

    osw_plat_logan_mbo_oce_apply(vif_name, &cfg);
}

static void osw_plat_logan_fix_vif_mbo_oce(const char *vif_name, struct osw_drv_vif_state *state)
{
    struct osw_drv_vif_state_ap *ap = &state->u.ap;

    mtk_ap_bss_info_t *f = mtk_ap_bss_info_fetcher(NULL, vif_name);
    while (mtk_ap_bss_info_fetcher_run(f) == false)
    {
    }

    const struct mtk_ap_bss_cfg *cfg = mtk_ap_bss_info_fetcher_get(f);
    if (cfg == NULL)
    {
        LOGD(LOG_PREFIX_LOGAN_MBO_OCE_VIF(vif_name, "no state reported by driver"));
        goto out;
    }

    if (cfg->mbo_valid) ap->mbo = cfg->mbo;
    if (cfg->oce_valid) ap->oce = cfg->oce;
    if (cfg->max_sta_valid) ap->max_sta = cfg->max_sta;

    if (cfg->rssi_thres_valid)
    {
        /* The driver keeps a single threshold where 0 means disabled, OSW
         * splits that into a value plus an enable flag.
         */
        ap->oce_min_rssi_dbm = cfg->rssi_thres_dbm;
        ap->oce_min_rssi_enable = (cfg->rssi_thres_dbm != 0);
    }

    if (cfg->retry_delay_valid) ap->oce_retry_delay_sec = cfg->retry_delay_sec;

    LOGT(LOG_PREFIX_LOGAN_MBO_OCE_VIF(
            vif_name,
            "state: mbo=%d oce=%d rssi_thres=%d (en=%d) retry_delay=%d max_sta=%d",
            ap->mbo,
            ap->oce,
            ap->oce_min_rssi_dbm,
            ap->oce_min_rssi_enable,
            ap->oce_retry_delay_sec,
            ap->max_sta));

out:
    mtk_ap_bss_info_drop(&f);
}
