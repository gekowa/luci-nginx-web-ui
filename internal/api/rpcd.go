// Package api is the only public management boundary. rpcd authorizes methods;
// its exec helper can forward only those methods to the private manager.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

// rpcd 23.05 derives blobmsg policies from JSON *values*, not type names.
// In particular {} and [] are table and array, and the integer 32 is INT32.
var methods = map[string]map[string]any{
	"status": {}, "getDraft": {}, "listCerts": {"cursor": ""}, "getJob": {"jobID": ""},
	"addressChoices": {}, "getLogs": {"source": "", "limit": 32, "id": ""},
	"saveDraft": {"revision": 32, "config": map[string]any{}}, "apply": {"revision": 32}, "enableLast": {}, "stop": {},
	"setCredentials": {"remove": false, "provider": "", "email": "", "terms": false, "secretId": "", "secretKey": "", "tokenId": "", "tokenKey": ""},
	"importCert":     {"id": "", "chainPEM": "", "keyPEM": ""}, "removeCert": {"id": ""}, "setRenewal": {"id": "", "enabled": false},
	"requestCert": {"action": "", "domains": []string{}, "environment": "", "autoRenew": false, "id": ""},
}

type response map[string]any

func failure(code, message string) response {
	return response{"ok": false, "code": code, "message": message}
}
func invalid() response     { return failure("invalid-arguments", "invalid method arguments") }
func unavailable() response { return failure("unavailable", "management service unavailable") }

const maxRequest = 2 << 20
const callTimeout = 55 * time.Second

type request struct {
	Method string          `json:"method"`
	Args   json.RawMessage `json:"args"`
}

func bounded(r io.Reader, n int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, n+1))
	if int64(len(b)) > n {
		return nil, errors.New("request too large")
	}
	return b, e
}

// RPC implements /usr/libexec/rpcd/nginx-webui list | call METHOD. Domain
// failures are JSON objects: rpcd does not forward an exec helper's exit code.
func RPC(ctx context.Context, p Paths, argv []string, in io.Reader, out io.Writer) error {
	enc := json.NewEncoder(out)
	if len(argv) == 1 && argv[0] == "list" {
		return enc.Encode(methods)
	}
	if len(argv) != 2 || argv[0] != "call" || methods[argv[1]] == nil {
		return enc.Encode(invalid())
	}
	b, e := bounded(in, maxRequest)
	if e != nil || !json.Valid(b) {
		return enc.Encode(invalid())
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	c, e := (&net.Dialer{}).DialContext(ctx, "unix", p.socket())
	if e != nil {
		return enc.Encode(unavailable())
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	if e = json.NewEncoder(c).Encode(request{argv[1], b}); e != nil {
		return enc.Encode(unavailable())
	}
	if e = c.(*net.UnixConn).CloseWrite(); e != nil {
		return enc.Encode(unavailable())
	}
	// Relay exact JSON; decoding into interface{} would round large integers.
	var reply json.RawMessage
	if e = json.NewDecoder(c).Decode(&reply); e != nil || len(reply) == 0 || reply[0] != '{' {
		return enc.Encode(unavailable())
	}
	return enc.Encode(reply)
}

type arguments map[string]json.RawMessage

// Validate exact field names, uniqueness and types before interpreting a
// method's required/optional alternatives. rpcd supplies session metadata on
// authenticated HTTP calls; never return, persist or use it as authority.
func parse(method string, b []byte) (arguments, bool) {
	schema, ok := methods[method]
	if !ok {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	start, e := d.Token()
	if e != nil || start != json.Delim('{') {
		return nil, false
	}
	a := arguments{}
	session := false
	for d.More() {
		name, e := d.Token()
		if e != nil {
			return nil, false
		}
		k, ok := name.(string)
		if !ok {
			return nil, false
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, false
		}
		if k == "ubus_rpc_session" {
			var s string
			if session || json.Unmarshal(raw, &s) != nil || !sessionPattern.MatchString(s) {
				return nil, false
			}
			session = true
			continue
		}
		typ, ok := schema[k]
		if !ok || a[k] != nil || len(raw) == 0 {
			return nil, false
		}
		switch typ.(type) {
		case string:
			ok = raw[0] == '"'
		case bool:
			ok = raw[0] == 't' || raw[0] == 'f'
		case int:
			var rev uint64
			ok = raw[0] >= '0' && raw[0] <= '9' && json.Unmarshal(raw, &rev) == nil
		case map[string]any:
			ok = raw[0] == '{'
		case []string:
			ok = raw[0] == '['
		}
		if !ok {
			return nil, false
		}
		a[k] = raw
	}
	_, e = d.Token()
	return a, e == nil && d.Decode(new(json.RawMessage)) == io.EOF
}
func (a arguments) exact(keys ...string) bool {
	if len(a) != len(keys) {
		return false
	}
	for _, k := range keys {
		if a[k] == nil {
			return false
		}
	}
	return true
}
func (a arguments) text(k string) string { var s string; _ = json.Unmarshal(a[k], &s); return s }
func (a arguments) flag(k string) bool   { return bytes.Equal(a[k], []byte("true")) }
func (a arguments) revision() uint64     { var n uint64; _ = json.Unmarshal(a["revision"], &n); return n }
