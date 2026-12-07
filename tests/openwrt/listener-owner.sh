# Guest-side fragment. port is a validated high loopback TCP port.
service=$(ubus call service list '{"name":"nginx-webui-proxy"}')
pid=$(printf '%s' "$service" | jsonfilter -e '@["nginx-webui-proxy"].instances.proxy.pid')
case $pid in ''|*[!0-9]*) exit 1;; esac
[ "$(printf '%s' "$service" | jsonfilter -e '@["nginx-webui-proxy"].instances.proxy.running')" = true ]
[ "$(readlink /proc/$pid/exe)" = /usr/sbin/nginx ]
[ "$(ubus call nginx-webui status | jsonfilter -e @.masterPID)" = "$pid" ]
addr=$(printf '0100007F:%04X' "$port")
inode=$(awk -v a="$addr" '$2==a && $4=="0A" {n++;i=$10} END {if(n!=1)exit 1;print i}' /proc/net/tcp)
for fd in /proc/$pid/fd/*; do
  if [ "$(readlink "$fd")" = "socket:[$inode]" ]; then printf '%s %s %s\n' "$pid" "$(cut -d' ' -f22 /proc/$pid/stat)" "$inode"; exit 0; fi
done
exit 1
