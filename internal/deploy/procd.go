package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"time"

	"luci-nginx-web-ui/internal/nginx"
)

const serviceName = "nginx-webui-proxy"
const instanceName = "proxy"
const nginxBin = "/usr/sbin/nginx"

var errProcd = errors.New("cannot control named proxy instance via procd")

type supervisor interface {
	state(context.Context) (int, error)
	start(context.Context) error
	reload(context.Context) error
	stop(context.Context) error
}

// ServiceCall invokes a named method on the procd service object. Installation
// wiring chooses the transport, never the browser.
type ServiceCall func(context.Context, string, any) ([]byte, error)
type procd struct {
	layout nginx.Layout
	call   ServiceCall
}

func ubus(ctx context.Context, method string, args any) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	b, err := json.Marshal(args)
	if err != nil {
		return nil, errProcd
	}
	out, err := exec.CommandContext(ctx, "/bin/ubus", "call", "service", method, string(b)).Output()
	if err != nil {
		return nil, errProcd
	}
	return out, nil
}
func (p procd) lookup(ctx context.Context) (int, bool, error) {
	out, err := p.call(ctx, "list", map[string]string{"name": serviceName})
	if err != nil {
		return 0, false, err
	}
	var s map[string]struct {
		Instances map[string]struct {
			Running bool `json:"running"`
			PID     int  `json:"pid"`
		} `json:"instances"`
	}
	if json.Unmarshal(out, &s) != nil || s == nil {
		return 0, false, errProcd
	}
	i, registered := s[serviceName].Instances[instanceName]
	if !i.Running {
		return 0, registered, nil
	}
	if i.PID <= 1 {
		return 0, registered, errProcd
	}
	return i.PID, registered, nil
}
func (p procd) state(ctx context.Context) (int, error) {
	pid, _, err := p.lookup(ctx)
	return pid, err
}
func (p procd) start(ctx context.Context) error {
	if err := p.stop(ctx); err != nil { // clear a dead registration before re-adding it
		return err
	}
	cmd := []string{nginxBin, "-p", p.layout.Prefix, "-c", filepath.Join(p.layout.Prefix, "control", "run.conf"), "-e", "/dev/null", "-g", "daemon off;"}
	_, err := p.call(ctx, "add", map[string]any{"name": serviceName, "script": "/etc/init.d/nginx-webui-proxy", "instances": map[string]any{instanceName: map[string]any{"command": cmd, "stdout": false, "stderr": false}}})
	return err
}
func (p procd) reload(ctx context.Context) error {
	_, err := p.call(ctx, "signal", map[string]any{"name": serviceName, "instance": instanceName, "signal": 1})
	return err
}
func (p procd) stop(ctx context.Context) error {
	_, registered, err := p.lookup(ctx)
	if err != nil || !registered {
		return err
	}
	_, err = p.call(ctx, "delete", map[string]string{"name": serviceName, "instance": instanceName})
	return err
}
