package api

import (
	"encoding/json"
	"testing"
)

func TestAddressChoices(t *testing.T) {
	var n networkDump
	json.Unmarshal([]byte(`{"interface":[{"interface":"lan","ipv4-address":[{"address":"192.168.1.1","mask":24}],"ipv6-address":[{"address":"fd00::1","mask":64}]},{"interface":"guest","ipv4-address":[{"address":"192.168.1.65","mask":26}]}]}`), &n)
	z := zoneDump{}
	h := map[string]hostHint{"a": {Name: "nas", IP: []string{"192.168.1.20", "192.168.1.70", "8.8.8.8"}, IP6: []string{"fd00::20", "fe80::9"}}}
	rows, known := lanHints(n, z, h)
	if !known || len(rows) != 2 || rows[0].IP != "192.168.1.20" || rows[1].IP != "fd00::20" {
		t.Fatal(known, rows)
	}
	if err := json.Unmarshal([]byte(`{"values":{"w":{"name":"wan","network":["wan"]}}}`), &z); err != nil {
		t.Fatal(err)
	}
	if rows, known := lanHints(n, z, h); known || len(rows) != 0 {
		t.Fatal("classified unzoned network as LAN", rows)
	}
}
