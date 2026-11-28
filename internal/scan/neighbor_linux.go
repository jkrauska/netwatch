//go:build linux

package scan

// Neighbors reads both neighbor caches with `ip neigh` (iproute2). Rows in
// FAILED/INCOMPLETE state carry no lladdr and are dropped by the parser; STALE
// rows are kept, and the ping sweep that follows each read is what pushes a
// departed host's row to FAILED so it stops being reported.
func Neighbors() []Neighbor {
	return parseIPNeigh(run("ip", "neigh", "show"))
}
