package deploy

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/model"
)

type beforeHUP struct {
	supervisor
	once func() error
}

func (h *beforeHUP) reload(ctx context.Context) error {
	if h.once != nil {
		f := h.once
		h.once = nil
		if err := f(); err != nil {
			return err
		}
	}
	return h.supervisor.reload(ctx)
}

func TestForeignReusableUDP(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var opt error
		err := c.Control(func(fd uintptr) { opt = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 0xf, 1) })
		if err != nil {
			return err
		}
		return opt
	}}
	foreign, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	ep := model.Endpoint{Host: "127.0.0.1", Port: foreign.LocalAddr().(*net.UDPAddr).Port}
	backend, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	r.cfg.Streams = []model.Stream{{ID: "udp", Enabled: true, Listen: ep, Backend: model.Endpoint{Host: "127.0.0.1", Port: backend.LocalAddr().(*net.UDPAddr).Port}, Protocol: "udp", TimeoutSeconds: 2}}
	b := r.save(t, a)
	if err := r.e.Apply(ctx, b); err == nil {
		t.Fatal("external reusable socket accepted")
	}
	if _, err = backend.WriteTo([]byte("foreign-owned"), foreign.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	foreign.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := foreign.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "foreign-owned" {
		t.Fatalf("external delivery lost %v", err)
	}
	foreign.Close()
	// Occupy the same reusable endpoint *after* preflight, while the
	// candidate is allowed to bind. Only post-probe ownership can catch it.
	var late net.PacketConn
	original := r.e.service
	r.e.service = &beforeHUP{original, func() error {
		var err error
		late, err = lc.ListenPacket(ctx, "udp4", foreign.LocalAddr().String())
		return err
	}}
	if err := r.e.Apply(ctx, b); err == nil || late == nil {
		t.Fatalf("late external binding not rejected: %v", err)
	}
	r.e.service = original
	if _, err = backend.WriteTo([]byte("still foreign"), late.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	late.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = late.ReadFrom(buf)
	late.Close()
	if err != nil || string(buf[:n]) != "still foreign" {
		t.Fatalf("rollback lost late external listener: %v", err)
	}
	r.response(t)
	if err := r.e.Apply(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Apply(ctx, b); err != nil {
		t.Fatal("self-owned sockets rejected", err)
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ep.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("via proxy")); err != nil {
		t.Fatal(err)
	}
	backend.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = backend.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "via proxy" {
		t.Fatalf("new UDP proxy not forwarding: %v", err)
	}
}
