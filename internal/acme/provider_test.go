package acme

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestNoUnprovenTXTDeletion(t *testing.T) {
	for _, p := range []Provider{Legacy, Tencent} {
		t.Run(string(p), func(t *testing.T) {
			const name = "_acme-challenge"
			value := strings.Repeat("a", 43)
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Method != "POST" || r.URL.Scheme != "https" || r.URL.RawQuery != "" {
					t.Fatal("unsafe request")
				}
				var b string
				if p == Legacy {
					if r.URL.Host != "dnsapi.cn" || r.URL.Path != "/Record.List" {
						t.Fatal("attempted unproven removal")
					}
					b = `{"status":{"code":"1"},"records":[{"id":"7","name":"_acme-challenge","type":"TXT","value":"changed"},{"id":"8","name":"_acme-challenge","type":"TXT","value":"` + value + `"}]}`
				} else {
					if r.URL.Host != tcHost || r.Header.Get("X-TC-Action") != "DescribeRecordFilterList" {
						t.Fatal("attempted unproven removal")
					}
					b = `{"Response":{"RequestId":"fixture","RecordList":[{"RecordId":7,"Name":"_acme-challenge","Type":"TXT","Value":"changed"},{"RecordId":8,"Name":"_acme-challenge","Type":"TXT","Value":"` + value + `"}]}}`
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(b))}, nil
			})}
			a := dnsAPI{Credentials{Provider: p}, client}
			rec := record{Zone: "fixture.test", ZoneID: "30", ID: "7", Name: name, Value: value}
			if e := a.remove(context.Background(), rec); e == nil {
				t.Fatal("claimed edited/reassigned record was removed")
			}
			rec.ID = ""
			if e := a.remove(context.Background(), rec); e == nil {
				t.Fatal("guessed missing receipt")
			}
		})
	}
}

func TestDeletionStillVisible(t *testing.T) {
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"status":{"code":"1"}}`
		if r.URL.Path == "/Record.List" {
			body = `{"status":{"code":"1"},"records":[{"id":"7","type":"TXT","name":"_acme-challenge","value":"old"}],"info":{"records_num":"1"}}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	a := dnsAPI{Credentials{Provider: Legacy}, client}
	if a.remove(context.Background(), record{Zone: "fixture.test", ZoneID: "30", ID: "7", Name: "_acme-challenge", Value: "old"}) == nil {
		t.Fatal("declared cleanup confirmed while the provider still returned the TXT")
	}
}

func TestChallengeUnderHostedParent(t *testing.T) {
	for _, pr := range []Provider{Legacy, Tencent} {
		t.Run(string(pr), func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				var b string
				if pr == Legacy {
					b = `{"status":{"code":"13"}}`
					if calls == 2 {
						b = `{"status":{"code":"1"},"domain":{"id":"30","name":"fixture.test"}}`
					}
				} else {
					b = `{"Response":{"RequestId":"fixture","Error":{"Code":"InvalidParameterValue.DomainNotExists"}}}`
					if calls == 2 {
						b = `{"Response":{"RequestId":"fixture","DomainInfo":{"Domain":"fixture.test"}}}`
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(b))}, nil
			})}
			r, e := (dnsAPI{Credentials{Provider: pr}, client}).zone(context.Background(), "_acme-challenge.app.fixture.test", "value")
			if e != nil || r.Name != "_acme-challenge.app" || r.Zone != "fixture.test" {
				t.Fatal("did not find hosted parent for a subdomain", e)
			}
		})
	}
}
