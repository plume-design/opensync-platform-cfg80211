#!/bin/sh

wait_proc()
{
    for i in $(seq 1 5); do pidof "$@" || return 0; sleep 1; done
    return 1
}

kill_proc()
{
    echo TERM "$@" ...; killall -TERM "$@"; wait_proc "$@" && return 0
    echo KILL "$@" ...; killall -KILL "$@"; wait_proc "$@" && return 0
}

wpa_hapd_stop()
{
    /etc/init.d/wpad stop
    kill_proc hostapd wpa_supplicant
    rm -rf /var/run/hostapd*
    rm -rf /var/run/wpa_supplicant*
}

wpa_hapd_start()
{
    /etc/init.d/wpad start
}

wpa_hapd_stop
wpa_hapd_start
