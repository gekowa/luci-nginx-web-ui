package nginx

import (
	"fmt"

	"luci-nginx-web-ui/internal/model"
)

func writeStream(b *configBuffer, streams []model.Stream, sockets validationListeners) {
	b.WriteString("stream {\n  access_log off;\n")
	for _, s := range streams {
		if b.err != nil {
			return
		}
		if !s.Enabled {
			continue
		}
		options := sockets.v6Option(s.Listen)
		if s.Protocol == "udp" {
			// Keep each datagram session on one worker. The deployer separately
			// verifies Linux socket ownership; reuseport does not prove exclusivity.
			options += " udp reuseport"
		}
		fmt.Fprintf(b, "  server {\n    listen %s%s;\n    proxy_pass %s;\n    proxy_connect_timeout %ds;\n    proxy_timeout %ds;\n  }\n", sockets.address(s.Listen, s.Protocol), options, backendAddress(s.Backend), s.TimeoutSeconds, s.TimeoutSeconds)
	}
	b.WriteString("}\n")
}
