//go:build !linux

package deploy

import (
	"errors"
	"luci-nginx-web-ui/internal/model"
)

func udpOwnership(c model.Config, _ int, _ bool) error {
	for _, r := range c.Streams {
		if r.Enabled && r.Protocol == "udp" {
			return errors.New("UDP ownership requires Linux")
		}
	}
	return nil
}
func processID(pid int) (string, error) {
	if pid != 0 {
		return "", errors.New("proxy process verification requires Linux")
	}
	return "", nil
}
func workers(pid int) (map[int]string, error) {
	_, err := processID(pid)
	return nil, err
}
func retired(old map[int]string, _ bool) (bool, error) {
	return len(old) == 0, nil
}
