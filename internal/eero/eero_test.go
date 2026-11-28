package eero

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeMAC(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:FF": "aa:bb:cc:dd:ee:ff",
		"0:a0:98:7b:c4:e1":  "00:a0:98:7b:c4:e1",
		"aa-bb-cc-dd-ee-ff": "aa:bb:cc:dd:ee:ff",
		"aabbccddeeff":      "",
		"zz:bb:cc:dd:ee:ff": "",
		"":                  "",
	}
	for in, want := range cases {
		if got := NormalizeMAC(in); got != want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMerge(t *testing.T) {
	name, host := "Indoor Cam", "cam1"
	got := merge(
		[]lease{
			{IP: "192.168.7.52", MAC: "34:3E:A4:44:58:49", Name: &name, Hostname: &host},
			{IP: "192.168.7.9", MAC: "11:22:33:44:55:66"},
		},
		[]reservation{
			{IP: "192.168.7.52", MAC: "34:3e:a4:44:58:49", Description: "cam"},
			{IP: "192.168.7.60", MAC: "aa:aa:aa:aa:aa:aa", Description: "offline box"},
		},
	)
	cam := got["34:3e:a4:44:58:49"]
	if !cam.Reserved || cam.ReservedIP != "192.168.7.52" || cam.ReservedName != "cam" ||
		cam.Name != "Indoor Cam" || cam.Hostname != "cam1" || cam.LeaseIP != "192.168.7.52" {
		t.Errorf("cam = %+v", cam)
	}
	if plain := got["11:22:33:44:55:66"]; plain.Reserved || plain.LeaseIP != "192.168.7.9" {
		t.Errorf("plain lease = %+v", plain)
	}
	if off := got["aa:aa:aa:aa:aa:aa"]; !off.Reserved || off.LeaseIP != "" {
		t.Errorf("reservation without lease = %+v", off)
	}
}

// TestFetchRunsCLI drives Fetch against a stub script standing in for eeroctl.
func TestFetchRunsCLI(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "eero")
	body := `#!/bin/sh
case "$*" in
  *"-n 158787"*leases*) echo '{"schema":"eero.network.dhcp.leases/v1","data":[{"ip":"192.168.7.5","mac":"aa:bb:cc:dd:ee:01","hostname":null,"name":"thing"}]}' ;;
  *"-n 158787"*reservations*) echo '{"schema":"x","data":[{"ip":"192.168.7.5","mac":"aa:bb:cc:dd:ee:01","description":"Thing"}]}' ;;
  *) echo "unexpected args: $*" >&2; exit 2 ;;
esac
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &Client{Cmd: script, Network: "158787"}
	got, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	info := got["aa:bb:cc:dd:ee:01"]
	if info.Name != "thing" || !info.Reserved || info.ReservedName != "Thing" {
		t.Errorf("info = %+v", info)
	}

	bad := &Client{Cmd: script, Network: "1"}
	if _, err := bad.Fetch(context.Background()); err == nil {
		t.Error("expected an error from a failing CLI")
	}
}
