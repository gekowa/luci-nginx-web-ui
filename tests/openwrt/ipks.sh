# Resolve the whole pair before uploading either member to the guest.
resolve_ipks() {
  dir=$1
  set -- "$dir"/nginx-webui_*.ipk
  if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then echo 'Expected exactly one backend IPK' >&2; return 2; fi
  backend_ipk=$1
  set -- "$dir"/luci-app-nginx-webui_*.ipk
  if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then echo 'Expected exactly one LuCI IPK' >&2; return 2; fi
  luci_ipk=$1
}
