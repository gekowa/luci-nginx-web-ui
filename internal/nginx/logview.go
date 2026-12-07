package nginx

import (
	"bytes"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type LogEntry struct {
	Time     time.Time `json:"time"`
	Status   int       `json:"status,omitempty"`
	Level    string    `json:"level,omitempty"`
	Category string    `json:"category,omitempty"`
}

func ReadLog(l Layout, source string, limit int) ([]LogEntry, error) {
	var path string
	switch source {
	case "access":
		path = l.AccessLog()
	case "error":
		path = l.ErrorLog()
	default:
		return nil, errors.New("unknown log source")
	}
	if limit < 1 || limit > 100 {
		return nil, errors.New("invalid log limit")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("log unavailable")
	}
	const capBytes = 256 << 10
	b, e := io.ReadAll(io.LimitReader(f, capBytes+1))
	if e != nil || len(b) > capBytes {
		return nil, errors.New("log unavailable")
	}
	end := bytes.LastIndexByte(b, '\n')
	rows := make([]LogEntry, 0, min(limit, 16))
	for end >= 0 && len(rows) < limit {
		start := bytes.LastIndexByte(b[:end], '\n')
		line := b[start+1 : end]
		end = start
		if len(line) > 128 {
			continue
		}
		fields := strings.SplitN(string(line), " ", 4)
		if len(fields) < 3 || fields[1] != source {
			continue
		}
		ts, e := time.Parse(time.RFC3339Nano, fields[0])
		if e != nil {
			continue
		}
		r := LogEntry{Time: ts.UTC()}
		if source == "access" {
			status, e := strconv.Atoi(fields[2])
			if len(fields) != 3 || len(fields[2]) != 3 || e != nil || status < 100 || status > 599 {
				continue
			}
			r.Status = status
		} else {
			if len(fields) != 4 || !slices.Contains(levelNames[:], fields[2]) {
				continue
			}
			switch fields[3] {
			case "listener address unavailable", "upstream TLS", "TLS handshake failed", "upstream connection failed", "upstream timeout", "listener bind", "process signal", "worker start", "nginx event":
			default:
				continue
			}
			r.Level = fields[2]
			r.Category = fields[3]
		}
		rows = append(rows, r)
	}
	return rows, nil
}
