# Copyright (c) 2020, Plume Design Inc. All rights reserved.
# 
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above copyright
#       notice, this list of conditions and the following disclaimer in the
#       documentation and/or other materials provided with the distribution.
#    3. Neither the name of the Plume Design Inc. nor the
#       names of its contributors may be used to endorse or promote products
#       derived from this software without specific prior written permission.
# 
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL Plume Design Inc. BE LIABLE FOR ANY
# DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
# (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
# ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
# SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

##############################################################################
#
# nl80211 vendor specific helpers for Mediatek
#
##############################################################################
UNIT_NAME := mtk
UNIT_DISABLE := $(if $(CONFIG_PLATFORM_IS_MTK),n,y)
UNIT_TYPE := LIB
UNIT_SRC += src/mtk_ap_bss_info.c
UNIT_SRC += src/mtk_ap_mld_info.c
UNIT_SRC += src/mtk_assoc_req_frm.c
UNIT_SRC += src/mtk_dfs_cac_req_frm.c
UNIT_SRC += src/mtk_family_id.c
UNIT_SRC += src/mtk_sta_mld_info.c
UNIT_SRC += src/mtk_vendor_cmd.c
UNIT_SRC += src/mtk_vendor_event.c
UNIT_SRC += src/mtk_scan_dump_req_frm.c
UNIT_CFLAGS := -I$(UNIT_PATH)/inc
UNIT_CFLAGS += $(if $(LIBNL3_HEADERS),$(LIBNL3_HEADERS),-I$(TARGET_DIR)/usr/include/libnl3)
UNIT_LDFLAGS += -lnl-3
UNIT_LDFLAGS += -lnl-genl-3
UNIT_EXPORT_CFLAGS := $(UNIT_CFLAGS)
UNIT_EXPORT_LDFLAGS := $(UNIT_LDFLAGS)
UNIT_DEPS += src/lib/ds
UNIT_DEPS += src/lib/common
UNIT_DEPS += src/lib/cr
