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

#ifndef MTK_VENDOR_EVENT_H_INCLUDED
#define MTK_VENDOR_EVENT_H_INCLUDED
#include <linux/nl80211.h>
#include <netlink/genl/genl.h>
/* Currently supported only channel switch event */
enum mtk_vendor_events
{
    MTK_VENDOR_EVENT_CH_SWITCH_STARTED,
    MTK_VENDOR_EVENT_CH_SWITCH,
    MTK_VENDOR_EVENT_UNSUPPORTED
};

struct mtk_vendor_channel
{
    uint32_t freq_mhz;
    uint32_t width;
    uint32_t center1;
    uint32_t center2;
    uint32_t chan_type;
    uint32_t cs_count;
    bool block_tx;
};

enum mtk_vendor_events mtk_event_vendor_command_decode(struct nlattr *nla_vendor_id, struct nlattr *nla_vendor_subcmd);
bool mtk_vendor_event_parse_channel(struct nlattr *nla_vendor_data, struct mtk_vendor_channel *channel_data);

#endif /* MTK_VENDOR_EVENT_H_INCLUDED */
