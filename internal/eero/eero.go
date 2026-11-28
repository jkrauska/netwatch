// Package eero pulls DHCP leases and reservations from an eero network by
// running the eeroctl CLI (https://github.com/fulviofreitas/eeroctl). eero has
// no local API, so everything goes through eero's cloud; the CLI owns the
// session and netwatch only reads its JSON output.
package eero

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/jkrauska/netwatch/internal/store"
)

// Client runs the eero CLI against one network.
type Client struct {
	// Cmd is the eeroctl executable (usually "eero").
	Cmd string
	// Network is the eero network ID. Empty uses the CLI's preferred network.
	Network string
	// Timeout bounds each CLI invocation.
	Timeout time.Duration
}

type lease struct {
	IP       string  `json:"ip"`
	MAC      string  `json:"mac"`
	Hostname *string `json:"hostname"`
	Name     *string `json:"name"`
}

type reservation struct {
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	Description string `json:"description"`
}

// Fetch returns what eero knows about each client, keyed by lowercase MAC.
func (c *Client) Fetch(ctx context.Context) (map[string]store.EeroInfo, error) {
	var leases []lease
	if err := c.run(ctx, &leases, "network", "dhcp", "leases"); err != nil {
		return nil, fmt.Errorf("leases: %w", err)
	}
	var reservations []reservation
	if err := c.run(ctx, &reservations, "network", "dhcp", "reservations"); err != nil {
		return nil, fmt.Errorf("reservations: %w", err)
	}
	return merge(leases, reservations), nil
}

func merge(leases []lease, reservations []reservation) map[string]store.EeroInfo {
	out := make(map[string]store.EeroInfo, len(leases))
	for _, l := range leases {
		mac := NormalizeMAC(l.MAC)
		if mac == "" {
			continue
		}
		info := out[mac]
		info.LeaseIP = l.IP
		info.Name = deref(l.Name)
		info.Hostname = deref(l.Hostname)
		out[mac] = info
	}
	for _, r := range reservations {
		mac := NormalizeMAC(r.MAC)
		if mac == "" {
			continue
		}
		info := out[mac]
		info.Reserved = true
		info.ReservedIP = r.IP
		info.ReservedName = r.Description
		out[mac] = info
	}
	return out
}

// run executes the CLI with JSON output and decodes the envelope's data array.
func (c *Client) run(ctx context.Context, into any, args ...string) error {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	full := []string{"-o", "json"}
	if c.Network != "" {
		full = append(full, "-n", c.Network)
	}
	full = append(full, args...)

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.Cmd, full...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		if msg != "" {
			return fmt.Errorf("%s %s: %w: %s", c.Cmd, strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("%s %s: %w", c.Cmd, strings.Join(args, " "), err)
	}
	return decodeEnvelope(stdout.Bytes(), into)
}

func decodeEnvelope(b []byte, into any) error {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if len(env.Data) == 0 {
		return fmt.Errorf("decode: no data field")
	}
	return json.Unmarshal(env.Data, into)
}

// NormalizeMAC lowercases and zero-pads a colon- or dash-separated MAC, or
// returns "" if it is not one.
func NormalizeMAC(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ":"))
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		if len(p) != 2 || !isHex(p) {
			return ""
		}
		parts[i] = p
	}
	return strings.Join(parts, ":")
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}
