# Guest fragment for the pinned traffic fixture. Do not read the system config,
# load HTTP DSOs, or bind a listener. A final unknown directive stops parsing
# even when the probe directive exists, before Nginx initializes the config.
umask 077
probe=$(mktemp -d /tmp/nginx-webui-probe.XXXXXX)
trap 'rm -f "$probe/check.conf"; rmdir "$probe"' EXIT
for form in 'image_filter test' 'slice 1k' 'addition_types text/plain'; do
  name=${form%% *}
  printf 'events {} http { server { location / { %s; } } } nginx_webui_probe_stop;\n' "$form" >"$probe/check.conf"
  if result=$(/usr/sbin/nginx -t -e stderr -p "$probe" -c "$probe/check.conf" 2>&1); then exit 2; fi
  case "$result" in
    *"unknown directive \"$name\" in $probe/check.conf:1"*) printf '%s\n' "$form"; exit 0;;
    *"unknown directive \"nginx_webui_probe_stop\" in $probe/check.conf:1"*) ;; # installed; try the next reviewed provider
    *) echo 'Could not establish Nginx fixture capability; refusing traffic test' >&2; exit 2;;
  esac
done
echo 'Traffic test requires an absent reviewed optional HTTP module' >&2
exit 2
