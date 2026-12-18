#!/bin/sh
# {# jinja-parse #}

#
# Collect MTK info
#
. "$LOGPULL_LIB"

collect_mtkwl()
{
    for phy in /sys/kernel/debug/ieee80211/*
    do
        # TX queue
        collect_file $phy/mt76/token
    done
}

collect_mtkaccel()
{
    collect_file /sys/kernel/debug/xt_flowoffload/enable
    collect_file /sys/kernel/debug/xt_flowoffload/hooks
}

collect_mtkmcast()
{
    collect_file /sys/devices/virtual/net/{{CONFIG_TARGET_LAN_BRIDGE_NAME}}/bridge/multicast_snooping
    collect_file /sys/kernel/debug/xt_flowoffload/hooks

    for if in /sys/devices/virtual/net/{{CONFIG_TARGET_LAN_BRIDGE_NAME}}/brif/*
    do
        # MU2
        collect_file "$if"/multicast_to_unicast
    done
}

collect_platform_mtk()
{
    collect_mtkwl
    collect_mtkaccel
    collect_mtkmcast
}

collect_platform_mtk
