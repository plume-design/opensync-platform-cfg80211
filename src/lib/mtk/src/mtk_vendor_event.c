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
#include <linux/nl80211.h>
#include <log.h>
#include <mtk_vendor_event.h>
#include <mtk_vendor_nl80211_copy.h>
#include <netlink/genl/genl.h>

bool mtk_vendor_event_parse_channel(struct nlattr *nla_vendor_data, struct mtk_vendor_channel *channel_data)
{
    if (WARN_ON(nla_vendor_data == NULL)) return false;
    if (WARN_ON(channel_data == NULL)) return false;

    struct nlattr *tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_MAX + 1];
    const int err = nla_parse_nested(tb, MTK_NL80211_VENDOR_ATTR_CH_SWITCH_MAX, nla_vendor_data, NULL);
    if (WARN_ON(err)) return false;

    struct nlattr *nl_freq = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_FREQ];
    struct nlattr *nl_width = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_CHANNEL_WIDTH];
    struct nlattr *nl_center1 = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_CHANNEL_CENTER_FREQ1];
    struct nlattr *nl_center2 = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_CHANNEL_CENTER_FREQ2];
    struct nlattr *nl_type = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_CHANNEL_TYPE];
    struct nlattr *nla_cs_count = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_COUNT];
    struct nlattr *nla_block_tx = tb[MTK_NL80211_VENDOR_ATTR_CH_SWITCH_BLOCK_TX];

    if (WARN_ON(nl_freq == NULL)) return false;
    if (WARN_ON(nl_width == NULL)) return false;
    if (WARN_ON(nl_center1 == NULL)) return false;

    channel_data->freq_mhz = nla_get_u32(nl_freq);
    channel_data->width = nla_get_u32(nl_width);
    channel_data->center1 = nla_get_u32(nl_center1);
    channel_data->center2 = nl_center2 ? nla_get_u32(nl_center2) : 0;
    channel_data->chan_type = nl_type ? nla_get_u32(nl_type) : 0;

    channel_data->cs_count = nla_cs_count ? nla_get_u32(nla_cs_count) : 0;
    channel_data->block_tx = nla_block_tx ? nla_get_flag(nla_block_tx) : 0;

    return true;
}

enum mtk_vendor_events mtk_event_vendor_command_decode(struct nlattr *nla_vendor_id, struct nlattr *nla_vendor_subcmd)
{
    if (WARN_ON(nla_vendor_id == NULL)) return MTK_VENDOR_EVENT_UNSUPPORTED;
    if (WARN_ON(nla_vendor_subcmd == NULL)) return MTK_VENDOR_EVENT_UNSUPPORTED;

    const uint32_t id = nla_get_u32(nla_vendor_id);
    const uint32_t subcmd = nla_get_u32(nla_vendor_subcmd);
    if (id != MTK_NL80211_VENDOR_ID) return MTK_VENDOR_EVENT_UNSUPPORTED;

    switch (subcmd)
    {
        case MTK_NL80211_VENDOR_EVENT_CH_SWITCH_STARTED:
            return MTK_VENDOR_EVENT_CH_SWITCH_STARTED;
        case MTK_NL80211_VENDOR_EVENT_CH_SWITCH:
            return MTK_VENDOR_EVENT_CH_SWITCH;
        default:
            return MTK_VENDOR_EVENT_UNSUPPORTED;
    }
}
