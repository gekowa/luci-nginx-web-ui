package nginx

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

type boundedLog struct {
	file        *os.File
	size, limit int64
}

func openBounded(path string, limit int64) (*boundedLog, error) {
	if limit < 128 {
		return nil, errors.New("nginx log limit too small")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	size := st.Size()
	if size > limit {
		if err = f.Truncate(0); err != nil {
			f.Close()
			return nil, err
		}
		size = 0
	}
	return &boundedLog{f, size, limit}, nil
}
func (o *boundedLog) append(line string) error {
	n := int64(len(line))
	if n > o.limit {
		return errors.New("nginx log record too large")
	}
	if o.size > o.limit-n {
		if err := o.file.Truncate(0); err != nil {
			return err
		}
		o.size = 0
	}
	w, err := o.file.WriteString(line)
	o.size += int64(w)
	return err
}

// LogCollector retains only locally generated event summaries, never raw nginx
// error messages (even at debug level). One daemon owns the socket for its
// entire lifetime, including proxy restarts. Serve must run exactly once.
type LogCollector struct {
	conn               *net.UnixConn
	access, diagnostic *boundedLog
}

// OpenLogs is called by the singleton manager after Layout.Prepare and before
// starting nginx. limit is the per-file byte cap (on volatile storage).
func OpenLogs(l Layout, limit int64) (*LogCollector, error) {
	if err := l.validate(); err != nil {
		return nil, err
	}
	g, err := user.LookupGroup(l.WorkerGroup)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return nil, err
	}
	// A crashed manager may leave an unbound socket inode in the trusted
	// prefix. Never unlink arbitrary files or another live receiver.
	if st, err := os.Lstat(l.LogSocket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("log receiver path is not a socket")
		}
		probe, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: l.LogSocket, Net: "unixgram"})
		if e == nil {
			probe.Close()
			return nil, errors.New("log receiver already running")
		}
		if !errors.Is(e, syscall.ECONNREFUSED) {
			return nil, e
		}
		if err = os.Remove(l.LogSocket); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: l.LogSocket, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	cleanup := func() { conn.Close(); os.Remove(l.LogSocket) }
	if err = os.Chown(l.LogSocket, -1, gid); err != nil {
		cleanup()
		return nil, err
	}
	if err = os.Chmod(l.LogSocket, 0620); err != nil {
		cleanup()
		return nil, err
	}
	a, err := openBounded(l.AccessLog(), limit)
	if err != nil {
		cleanup()
		return nil, err
	}
	e, err := openBounded(l.ErrorLog(), limit)
	if err != nil {
		cleanup()
		a.file.Close()
		return nil, err
	}
	return &LogCollector{conn, a, e}, nil
}

// Close wakes Serve. A stale socket inode is reclaimed at next startup.
func (c *LogCollector) Close() error { return c.conn.Close() }
func (c *LogCollector) Serve() error {
	defer c.access.file.Close()
	defer c.diagnostic.file.Close()
	defer c.conn.Close()
	var buf [4096]byte
	for {
		n, _, err := c.conn.ReadFromUnix(buf[:])
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		tag, msg, priority, ok := syslogEvent(buf[:n])
		if !ok {
			continue
		}
		var line string
		out := c.diagnostic
		switch tag {
		case "nwaccess":
			if len(msg) != 3 || msg[0] < '1' || msg[0] > '5' || msg[1] < '0' || msg[1] > '9' || msg[2] < '0' || msg[2] > '9' {
				continue
			}
			out = c.access
			line = "access " + string(msg)
		case "nwerror":
			line = "error " + levelNames[priority%8] + " " + classify(msg)
		default:
			continue
		}
		if err = out.append(time.Now().UTC().Format(time.RFC3339Nano) + " " + line + "\n"); err != nil {
			return err
		}
	}
}

var levelNames = [8]string{"emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"}

// nginx's nohostname frames: <PRI>Mon dd hh:mm:ss tag: payload. Only parse
// the header at its defined offset; an attacker-controlled substring in the
// request/error payload is never treated as a second syslog frame.
func syslogEvent(b []byte) (string, []byte, int, bool) {
	end := bytes.IndexByte(b, '>')
	if len(b) < 1 || b[0] != '<' || end < 2 || end > 4 {
		return "", nil, 0, false
	}
	pri, err := strconv.Atoi(string(b[1:end]))
	if err != nil || pri < 0 || pri > 191 {
		return "", nil, 0, false
	}
	body := b[end+1:]
	if len(body) < 17 || body[15] != ' ' {
		return "", nil, 0, false
	}
	tag, msg, ok := bytes.Cut(body[16:], []byte(": "))
	if !ok {
		return "", nil, 0, false
	}
	return string(tag), bytes.TrimSpace(msg), pri, true
}
var unavailableAddress = []byte("(" + strconv.Itoa(int(syscall.EADDRNOTAVAIL)) + ":")

func classify(msg []byte) string {
	// These strings choose fixed diagnostic categories. No substring, even
	// from a normally trustworthy field such as a hostname, is copied out.
	if bytes.Contains(msg, []byte("bind()")) && bytes.Contains(msg, unavailableAddress) {
		return "listener address unavailable"
	}
	for _, kind := range []struct{ needle, category string }{{"upstream SSL", "upstream TLS"}, {"SSL_do_handshake() failed", "TLS handshake failed"}, {"connect() failed", "upstream connection failed"}, {"upstream timed out", "upstream timeout"}, {"bind()", "listener bind"}, {"signal process", "process signal"}, {"start worker process", "worker start"}} {
		if bytes.Contains(msg, []byte(kind.needle)) {
			return kind.category
		}
	}
	return "nginx event"
}
