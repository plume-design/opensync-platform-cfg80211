#!/bin/sh -e
# Checks if BSS is up using platform-specific tools.
#
# 1. Ensures the VAP is managed by the driver
# 2. Checks if channels are available in this regulatory domain
# 3. Validates the presence of the association by checking AP's SSID


vap=$1

if ! iw dev $vap info >/dev/null 2>/dev/null
then
    # Possibly handled by a different driver.
    exit 0
fi


out_of_channels()
{
    radio=$(cat /sys/class/net/$1/phy80211/name)
    chan_cnt=$(iw phy "$radio" channels | grep "MHz \[" | grep -v "(disabled)" -c)
    nop_cnt=$(iw phy "$radio" channels | grep "DFS state" | grep "unavailable" -c)

    test \
        $chan_cnt -gt 0 -a \
        $chan_cnt -eq $nop_cnt
}

if out_of_channels "$vap"
then
    log_warn "$vap($radio): all channels happen to be dfs in this regdomain and all are unavailable"
    exit 0
fi


if ! iw "$vap" info | grep -q "ssid "
then
    log_warn "$vap: no ssid in iw info output: AP is not beaconing/STA is not associated"
    exit 1
fi

vap_type=$(iw "$vap" info | grep "type" | awk '{print $2}')

if [ "$vap_type" = "AP" ]; then
    if ! timeout 1 hostapd_cli -i "$vap" status | grep -q "state=ENABLED"; then
        log_warn "$vap: state in hostapd_cli status is not ENABLED"
        exit 1
    fi
else
    if ! timeout 1 wpa_cli -i "$vap" status | grep -q "wpa_state=COMPLETED"; then
        log_warn "$vap: wpa_state in wpa_cli status is not COMPLETED"
        exit 1
    fi
fi

exit 0
