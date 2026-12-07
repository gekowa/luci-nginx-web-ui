# Guest-side fragment called with the boot-pinned transport. Undo only objects
# owned by this run. Never delete a pre-existing configuration or stop system nginx.
for entry in client:test watch:watch; do
  file=$d/${entry%:*}.pid; [ -f "$file" ] || continue
  pid=$(cat "$file"); exe=$d/${entry#*:}
  if [ "$(readlink /proc/$pid/exe 2>/dev/null || :)" = "$exe" ]; then kill "$pid"; fi
done
incomplete() { echo "$1; evidence incomplete; preserving $d" >&2; exit 2; }
if [ -f "$d/installing" ]; then
  [ -s "$d/mount-id" ] && [ -s "$d/mount-dir" ] && [ -s "$d/staging" ] || incomplete 'No installed fixture mount identity'
fi
if [ -f "$d/staging" ]; then
  stage=$(cat "$d/staging"); case $stage in /etc/.nginx-webui-stage.[a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9]) ;; *) incomplete 'Missing staging identity';; esac
  if [ -d "$stage/root" ] && [ ! -f "$d/installing" ]; then
    # Publication did not occur. The live path, if present, is not ours.
    rmdir "$stage/root"
  elif [ -f "$d/mount-dir" ]; then
    mounted=$(awk '$5=="/etc/nginx-webui" {print $1, $(NF-2), $(NF-1); n++} END {exit n>1 ? 1 : 0}' /proc/self/mountinfo) || incomplete 'Ambiguous mount'
    if [ -n "$mounted" ]; then
      [ ! -f "$d/unmounting" ] || incomplete 'Mount present after teardown began; discard disposable VM'
      case $mounted in *" tmpfs $d") ;; *) incomplete 'Foreign mount';; esac
      [ -s "$d/mount-id" ] || incomplete 'Fixture mount ID was not committed'
      id=$(cat "$d/mount-id"); [ "$mounted" = "$id tmpfs $d" ] || incomplete 'Replaced mount'
      [ "$(cat /etc/nginx-webui/.traffic-owner)" = "$d" ] || incomplete 'Missing fixture owner'
    elif [ -f "$d/installing" ]; then
      incomplete 'Installed fixture mount is missing'
    elif [ -f "$d/mount-id" ] && [ ! -f "$d/unmounting" ]; then
      incomplete 'Published fixture mount is missing'
    fi
    if [ -f "$d/installing" ]; then
      if [ -x /usr/sbin/nginx-webui ]; then
        ubus -t 90 call nginx-webui stop >/dev/null || /etc/init.d/nginx-webui-proxy stop
      fi
      for pkg in luci-app-nginx-webui nginx-webui; do
        listed=$(opkg list-installed "$pkg"); if [ -n "$listed" ]; then opkg remove "$pkg"; fi
        listed=$(opkg list-installed "$pkg"); [ -z "$listed" ] || incomplete 'Fixture package removal not confirmed'
      done
      test ! -e /usr/sbin/nginx-webui; test ! -L /var/run/nginx-webui; rm -rf /var/run/nginx-webui
      rm "$d/installing"  # Removal completed while the allocated mount was present.
    fi
    if [ -n "$mounted" ]; then
      # A retry may remove the exposed directory, but must never unmount again.
      : >"$d/unmounting"
      umount /etc/nginx-webui
    fi
    if [ -e /etc/nginx-webui ] || [ -L /etc/nginx-webui ]; then
      [ ! -L /etc/nginx-webui ]; expected=$(cat "$d/mount-dir"); [ -n "$expected" ]
      actual=$(cd /etc/nginx-webui && ls -di .); [ "$actual" = "$expected" ] || incomplete 'Foreign directory'
      rmdir /etc/nginx-webui
    fi
  fi
  [ ! -d "$stage" ] || rmdir "$stage"
fi
observed=true; if [ -s "$d/watch.err" ]; then cat "$d/watch.err" >&2; observed=false; fi
rm -f "$d"/watch "$d"/test "$d"/inputs.tmp "$d"/inputs "$d"/applied "$d"/trace "$d"/watch.err "$d"/watch.pid "$d"/client.pid "$d"/ready "$d"/result "$d"/mount-dir "$d"/mount-dir.new "$d"/mount-id "$d"/mount-id.new "$d"/unmounting "$d"/staging "$d"/nginx-webui.ipk "$d"/luci-app-nginx-webui.ipk
rmdir "$d"; "$observed"
