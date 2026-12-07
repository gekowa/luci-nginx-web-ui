// nginx-webui serves a private management socket or the rpcd exec ABI.
package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"luci-nginx-web-ui/internal/acme"
	"luci-nginx-web-ui/internal/api"
	"luci-nginx-web-ui/internal/deploy"
)

func run(ctx context.Context, args []string) error {
	p := api.Target()
	if len(args) == 0 {
		return errors.New("missing mode")
	}
	switch args[0] {
	case "list", "call":
		return api.RPC(ctx, p, args, os.Stdin, os.Stdout)
	case "serve":
		if len(args) == 1 {
			return api.Serve(ctx, p)
		}
	case "dns-hook":
		if len(args) == 2 {
			return acme.DNSHook(ctx, p.Root, os.Getenv("NGINX_WEBUI_JOB"), args[1], os.Stdin)
		}
	case "proxy-restore", "proxy-stop", "proxy-restart", "proxy-shutdown":
		if len(args) == 1 {
			e, err := deploy.New(p.Root, p.Layout)
			if err != nil {
				return err
			}
			op, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			return e.Control(op, args[0])
		}
	}
	return errors.New("invalid mode")
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if run(ctx, os.Args[1:]) != nil {
		os.Exit(1)
	}
}
