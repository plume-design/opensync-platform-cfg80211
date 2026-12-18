#!/bin/sh
# command syntax:
#   ${INSTALL_PREFIX}/scripts/fm_update_syslog_size  <size>
#
#   <size>      Size of syslog file in bytes
#

SYSLOG_FILE_SIZE=$1

s=$(/sbin/uci get system.@system[0].log_size)
[ $s -eq $SYSLOG_FILE_SIZE ] && exit 0

/sbin/uci set system.@system[0].log_size=$SYSLOG_FILE_SIZE
/sbin/uci commit
/etc/init.d/log restart
