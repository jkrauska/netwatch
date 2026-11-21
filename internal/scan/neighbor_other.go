//go:build !linux

package scan

// Neighbors reads the IPv4 ARP cache with `arp -an` and the IPv6 NDP cache
// with `ndp -an`, the macOS/BSD tools.
func Neighbors() []Neighbor {
	var out []Neighbor
	out = append(out, parseARP(run("arp", "-an"))...)
	out = append(out, parseNDP(run("ndp", "-an"))...)
	return out
}
