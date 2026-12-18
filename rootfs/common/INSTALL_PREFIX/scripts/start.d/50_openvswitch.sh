#!/bin/sh
# {# jinja-parse #}

echo -n 'Starting Open vSwitch ...'
# start openvswitch
{% if CONFIG_PLATFORM_IS_MTK %}
/etc/init.d/openvswitch restart
{% else %}
/etc/init.d/openvswitch start
{% endif %}

# Wait until ovsdb is ready
while ! ovsdb-client list-dbs > /dev/null 2>&1
do
    sleep 1
    echo -n .
done
