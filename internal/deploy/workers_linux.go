package deploy

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Nginx starts new workers before telling the old ones to stop accepting.
// Snapshot only direct children of the procd-reported master. The target
// kernel lacks /proc/PID/task/PID/children; parent PID is available in stat.
// We inspect process state, never signal by PID/name or inspect TCP tables.
func workers(master int) (map[int]string, error) {
	if master == 0 {
		return nil, nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, errProcd
	}
	out := map[int]string{}
	parent := strconv.Itoa(master)
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		fields, err := processStat(pid)
		if err != nil {
			return nil, err
		}
		if fields != nil && fields[1] == parent {
			out[pid] = fields[19]
		}
	}
	return out, nil
}
func processStat(pid int) ([]string, error) {
	if pid <= 1 {
		return nil, nil
	}
	return parseProcessStat(os.ReadFile(proc(pid, "stat")))
}
func parseProcessStat(b []byte, err error) ([]string, error) {
	if vanished(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errProcd
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return nil, errProcd
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return nil, errProcd
	}
	if f[0] == "Z" || f[0] == "X" {
		return nil, nil
	}
	return f, nil
}
func vanished(err error) bool { return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) }
func processID(pid int) (string, error) {
	f, err := processStat(pid)
	if f == nil {
		return "", err
	}
	return f[19], nil
}
func retired(before map[int]string, allowDraining bool) (bool, error) {
	for pid, identity := range before {
		now, err := processID(pid)
		if err != nil {
			return false, err
		}
		if now != identity {
			delete(before, pid)
			continue
		}
		if allowDraining {
			b, err := os.ReadFile(proc(pid, "cmdline"))
			if vanished(err) {
				delete(before, pid)
				continue
			}
			if err != nil {
				return false, errProcd
			} // After setting this title nginx closes all listeners before returning to its event loop. Established streams may remain alive indefinitely.
			if string(bytes.TrimRight(b, "\x00 ")) == "nginx: worker process is shutting down" {
				delete(before, pid)
				continue
			}
		}
		return false, nil
	}
	return true, nil
}
