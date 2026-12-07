// nginx-webui-dns is sourced indirectly by the private acme.sh DNS bridge.
package main

import (
	"context"
	"luci-nginx-web-ui/internal/acme"
	"os"
)

func main() {
	if len(os.Args) != 2 || acme.DNSHook(context.Background(), os.Getenv("NGINX_WEBUI_ROOT"), os.Getenv("NGINX_WEBUI_JOB"), os.Args[1], os.Stdin) != nil {
		os.Exit(1)
	}
}
