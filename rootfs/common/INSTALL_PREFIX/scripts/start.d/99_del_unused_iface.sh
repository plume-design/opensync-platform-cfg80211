#!/bin/sh
# {# jinja-parse #}

for iface in {{CONFIG_WIFI_UNUSED_IFACE_LIST}}
do
    echo -e "Deleting $iface\n"
    iw dev $iface del > /dev/null
done
