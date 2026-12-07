package acme

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errAuth = errors.New("dns-authentication")
var errDNS = errors.New("dns-provider")
var errNoZone = errors.New("dns-zone")
var providerHTTP = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second}, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const tcHost = "dnspod.tencentcloudapi.com"

type dnsAPI struct {
	c    Credentials
	http *http.Client
}
type record struct{ Zone, ZoneID, Name, Value, ID string }

func hash(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}
func (a dnsAPI) send(r *http.Request, out any) error {
	res, e := a.http.Do(r)
	if e != nil {
		return errDNS
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return errAuth
	}
	if res.StatusCode != 200 {
		return errDNS
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(b) > 1<<20 || json.Unmarshal(b, out) != nil {
		return errDNS
	}
	return nil
}

type legacyReply struct {
	Status struct{ Code json.Number }
	Domain struct {
		ID   json.Number
		Name string
	}
	Record struct{ ID json.Number }
	Info   struct {
		Total json.Number `json:"record_total"`
	}
	Records []struct {
		ID                json.Number
		Name, Type, Value string
	}
}

func (a dnsAPI) legacy(ctx context.Context, action string, f url.Values) (v legacyReply, e error) {
	f.Set("format", "json")
	f.Set("lang", "en")
	f.Set("login_token", a.c.TokenID+","+a.c.TokenKey)
	r, e := http.NewRequestWithContext(ctx, "POST", "https://dnsapi.cn/"+action, strings.NewReader(f.Encode()))
	if e != nil {
		return v, errDNS
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "nginx-webui/1 ("+a.c.Email+")")
	if e = a.send(r, &v); e != nil {
		return v, e
	}
	switch v.Status.Code.String() {
	case "1":
		return v, nil
	case "-1", "-7", "-8", "7", "83", "85":
		return v, errAuth
	case "8":
		if action == "Domain.Info" {
			return v, errAuth
		}
	case "6", "13":
		if action == "Domain.Info" {
			return v, errNoZone
		}
	case "10":
		if action == "Record.List" {
			return v, nil
		}
	}
	return v, errDNS
}

type modernReply struct {
	Response struct {
		RequestID       string
		Error           *struct{ Code string }
		DomainInfo      struct{ Domain string }
		RecordID        json.Number
		RecordCountInfo struct{ TotalCount json.Number }
		RecordList      []struct {
			RecordID          json.Number
			Name, Type, Value string
		}
	}
}

func (a dnsAPI) modern(ctx context.Context, action string, p map[string]any) (v modernReply, e error) {
	body, e := json.Marshal(p)
	if e != nil {
		return v, errDNS
	}
	r, e := http.NewRequestWithContext(ctx, "POST", "https://"+tcHost+"/", bytes.NewReader(body))
	if e != nil {
		return v, errDNS
	}
	now := time.Now().UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	date := now.Format("2006-01-02")
	scope := date + "/dnspod/tc3_request"
	const signed = "content-type;host;x-tc-action"
	canonical := "POST\n/\n\ncontent-type:application/json\nhost:" + tcHost + "\nx-tc-action:" + strings.ToLower(action) + "\n\n" + signed + "\n" + hash(body)
	key := mac(mac(mac([]byte("TC3"+a.c.SecretKey), date), "dnspod"), "tc3_request")
	sig := mac(key, "TC3-HMAC-SHA256\n"+ts+"\n"+scope+"\n"+hash([]byte(canonical)))
	r.Header.Set("Authorization", "TC3-HMAC-SHA256 Credential="+a.c.SecretID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(sig))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-TC-Action", action)
	r.Header.Set("X-TC-Version", "2021-03-23")
	r.Header.Set("X-TC-Timestamp", ts)
	if e = a.send(r, &v); e != nil {
		return v, e
	}
	if ce := v.Response.Error; ce != nil {
		switch {
		case ce.Code == "ResourceNotFound.NoDataOfRecord" && action == "DescribeRecordFilterList" && v.Response.RequestID != "":
			v.Response.RecordCountInfo.TotalCount = "0"
			return v, nil
		case strings.HasPrefix(ce.Code, "AuthFailure"), strings.HasPrefix(ce.Code, "UnauthorizedOperation"), strings.HasPrefix(ce.Code, "OperationDenied."):
			return v, errAuth
		case ce.Code == "ResourceNotFound.NoDataOfDomain", ce.Code == "InvalidParameterValue.DomainNotExists", ce.Code == "InvalidParameter.DomainInvalid":
			if action == "DescribeDomain" {
				return v, errNoZone
			}
		}
		return v, errDNS
	}
	if v.Response.RequestID == "" {
		return v, errDNS
	}
	return v, nil
}
func (a dnsAPI) zone(ctx context.Context, name, value string) (record, error) {
	for _, zone, _ := strings.Cut(name, "."); strings.Contains(zone, "."); _, zone, _ = strings.Cut(zone, ".") {
		r := record{Zone: zone, Name: strings.TrimSuffix(name, "."+zone), Value: value}
		var e error
		if a.c.Provider == Legacy {
			var v legacyReply
			v, e = a.legacy(ctx, "Domain.Info", url.Values{"domain": {zone}})
			if e == nil {
				r.ZoneID = v.Domain.ID.String()
				if !digits.MatchString(r.ZoneID) || !strings.EqualFold(v.Domain.Name, zone) {
					return record{}, errDNS
				}
			}
		} else {
			var v modernReply
			v, e = a.modern(ctx, "DescribeDomain", map[string]any{"Domain": zone})
			if e == nil && !strings.EqualFold(v.Response.DomainInfo.Domain, zone) {
				return record{}, errDNS
			}
		}
		if e == nil {
			return r, nil
		}
		if !errors.Is(e, errNoZone) {
			return record{}, e
		}
	}
	return record{}, errNoZone
}
func (a dnsAPI) create(ctx context.Context, r record) (string, error) {
	var id string
	if a.c.Provider == Legacy {
		v, e := a.legacy(ctx, "Record.Create", url.Values{"domain_id": {r.ZoneID}, "sub_domain": {r.Name}, "value": {r.Value}, "record_type": {"TXT"}, "record_line": {"默认"}})
		if e != nil {
			return "", e
		}
		id = v.Record.ID.String()
	} else {
		v, e := a.modern(ctx, "CreateRecord", map[string]any{"Domain": r.Zone, "SubDomain": r.Name, "RecordType": "TXT", "RecordLine": "默认", "RecordLineId": "0", "Value": r.Value, "TTL": 600})
		if e != nil {
			return "", e
		}
		id = v.Response.RecordID.String()
	}
	if !digits.MatchString(id) || id == "0" {
		return "", errDNS
	}
	return id, nil
}

// An ID alone is insufficient: it might have been reassigned or the TXT edited.
// A missing/partial list is not evidence of cleanup, particularly just after add.
func (a dnsAPI) inspect(ctx context.Context, r record) (owned, absent bool, err error) {
	matching := false
	visit := func(id, name, typ, value string) {
		if id == r.ID || name == r.Name && typ == "TXT" && value == r.Value {
			matching = true
		}
		if id == r.ID && name == r.Name && typ == "TXT" && value == r.Value {
			owned = true
		}
	}
	if a.c.Provider == Legacy {
		v, e := a.legacy(ctx, "Record.List", url.Values{"domain_id": {r.ZoneID}, "sub_domain": {r.Name}, "record_type": {"TXT"}, "length": {"3000"}})
		if e != nil {
			return false, false, e
		}
		for _, item := range v.Records {
			visit(item.ID.String(), item.Name, item.Type, item.Value)
		}
		n, e := v.Info.Total.Int64()
		return owned, !matching && (v.Status.Code == "10" || e == nil && n == int64(len(v.Records))), nil
	}
	v, e := a.modern(ctx, "DescribeRecordFilterList", map[string]any{"Domain": r.Zone, "SubDomain": r.Name, "RecordValue": r.Value})
	if e != nil {
		return false, false, e
	}
	for _, item := range v.Response.RecordList {
		visit(item.RecordID.String(), item.Name, item.Type, item.Value)
	}
	n, e := v.Response.RecordCountInfo.TotalCount.Int64()
	return owned, !matching && e == nil && n == int64(len(v.Response.RecordList)), nil
}
func (a dnsAPI) remove(ctx context.Context, r record) error {
	if !digits.MatchString(r.ID) {
		return errDNS
	}
	owned, _, err := a.inspect(ctx, r)
	if err != nil {
		return err
	}
	if !owned {
		return errDNS
	}
	if a.c.Provider == Legacy {
		_, err = a.legacy(ctx, "Record.Remove", url.Values{"domain_id": {r.ZoneID}, "record_id": {r.ID}})
	} else {
		id, e := strconv.ParseUint(r.ID, 10, 64)
		if e != nil {
			return errDNS
		}
		_, err = a.modern(ctx, "DeleteRecord", map[string]any{"Domain": r.Zone, "RecordId": id})
	}
	if err != nil {
		return err
	}
	_, absent, err := a.inspect(ctx, r)
	if err != nil {
		return err
	}
	if !absent {
		return errDNS
	}
	return nil
}
