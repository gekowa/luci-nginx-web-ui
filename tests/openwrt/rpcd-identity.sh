rpcd_identity() {
  pid=$(pidof rpcd) || return 1; case $pid in ''|*[!0-9]*) return 1;; esac
  ticks=$(cut -d' ' -f22 "/proc/$pid/stat") || return 1; case $ticks in ''|*[!0-9]*) return 1;; esac
  listing=$(ubus -v list session) || return 1
  object=$(printf '%s\n' "$listing" | sed -n '1s/^.* @\([0-9a-f]\{8\}\)$/\1/p'); [ -n "$object" ] || return 1
  printf '%s %s @%s\n' "$pid" "$ticks" "$object"
}
