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
#include <string.h>

#include <net/if.h>

#include "mtk_vendor_nl80211_copy.h"
#include <mtk_ap_bss_info.h>
#include <mtk_family_id.h>
#include <mtk_vendor_cmd.h>

struct mtk_ap_bss_info
{
    cr_state_t state;
    cr_context_t *ctx;
    cr_nl_cmd_t *family_id;
    cr_nl_cmd_t *req;

    bool ok;
    int ifindex;
    char *vif_name;
    struct mtk_ap_bss_cfg cfg;
};

static mtk_ap_bss_info_t *mtk_ap_bss_info_alloc(cr_context_t *ctx, const char *vif_name)
{
    mtk_ap_bss_info_t *info = CALLOC(1, sizeof(*info));
    info->ctx = ctx;
    info->vif_name = STRDUP(vif_name);
    return info;
}

void mtk_ap_bss_info_drop(mtk_ap_bss_info_t **info)
{
    if (*info == NULL) return;
    cr_nl_cmd_drop(&(*info)->req);
    cr_nl_cmd_drop(&(*info)->family_id);
    FREE((*info)->vif_name);
    FREE(*info);
    *info = NULL;
}

/* fetcher */

mtk_ap_bss_info_t *mtk_ap_bss_info_fetcher(cr_context_t *ctx, const char *vif_name)
{
    if (WARN_ON(vif_name == NULL)) return NULL;
    return mtk_ap_bss_info_alloc(ctx, vif_name);
}

static bool mtk_ap_bss_info_fetcher_parse(mtk_ap_bss_info_t *f)
{
    if (f == NULL) return false;
    if (cr_nl_cmd_is_ok(f->req) == false) return false;

    struct nl_msg **resp = cr_nl_cmd_resps(f->req);
    while (resp && *resp)
    {
        if (mtk_vendor_cmd_get_ap_bss_parse(*resp, &f->cfg)) return true;
        resp++;
    }
    return false;
}

bool mtk_ap_bss_info_fetcher_run(mtk_ap_bss_info_t *f)
{
    if (f == NULL) return true;
    CR_BEGIN(&f->state);
    f->ifindex = if_nametoindex(f->vif_name);

    f->family_id = cr_nl_cmd(NULL, NETLINK_GENERIC, mtk_family_id_msg());
    while (cr_nl_cmd_run(f->family_id) == false)
    {
        CR_YIELD(&f->state);
    }

    f->req = cr_nl_cmd(
            f->ctx,
            NETLINK_GENERIC,
            mtk_vendor_cmd_get_ap_bss_msg(mtk_family_id_parse(cr_nl_cmd_resp(f->family_id)), f->ifindex));
    while (cr_nl_cmd_run(f->req) == false)
    {
        CR_YIELD(&f->state);
    }

    f->ok = mtk_ap_bss_info_fetcher_parse(f);
    CR_END(&f->state);
}

const struct mtk_ap_bss_cfg *mtk_ap_bss_info_fetcher_get(const mtk_ap_bss_info_t *f)
{
    if (f == NULL) return NULL;
    if (f->ok == false) return NULL;
    return &f->cfg;
}

/* setter */

mtk_ap_bss_info_t *mtk_ap_bss_info_setter(cr_context_t *ctx, const char *vif_name, const struct mtk_ap_bss_cfg *cfg)
{
    if (WARN_ON(vif_name == NULL)) return NULL;
    if (WARN_ON(cfg == NULL)) return NULL;
    mtk_ap_bss_info_t *s = mtk_ap_bss_info_alloc(ctx, vif_name);
    s->cfg = *cfg;
    return s;
}

bool mtk_ap_bss_info_setter_run(mtk_ap_bss_info_t *s)
{
    if (s == NULL) return true;
    CR_BEGIN(&s->state);
    s->ifindex = if_nametoindex(s->vif_name);

    s->family_id = cr_nl_cmd(NULL, NETLINK_GENERIC, mtk_family_id_msg());
    while (cr_nl_cmd_run(s->family_id) == false)
    {
        CR_YIELD(&s->state);
    }

    s->req = cr_nl_cmd(
            s->ctx,
            NETLINK_GENERIC,
            mtk_vendor_cmd_set_ap_bss_msg(mtk_family_id_parse(cr_nl_cmd_resp(s->family_id)), s->ifindex, &s->cfg));
    while (cr_nl_cmd_run(s->req) == false)
    {
        CR_YIELD(&s->state);
    }

    s->ok = cr_nl_cmd_is_ok(s->req);
    CR_END(&s->state);
}

bool mtk_ap_bss_info_setter_ok(const mtk_ap_bss_info_t *s)
{
    if (s == NULL) return false;
    return s->ok;
}
