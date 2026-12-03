package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// DB is a SQLite-backed persistence layer for the host inventory. It uses the
// pure-Go modernc.org/sqlite driver (no cgo) so builds and cross-compilation
// stay trivial. IP-list fields are stored as JSON-encoded text columns and
// timestamps as RFC3339 strings.
type DB struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS hosts (
	key           TEXT PRIMARY KEY,
	mac           TEXT NOT NULL DEFAULT '',
	vendor        TEXT NOT NULL DEFAULT '',
	ipv4          TEXT NOT NULL DEFAULT '[]',
	secondary_ips TEXT NOT NULL DEFAULT '[]',
	ipv6_local    TEXT NOT NULL DEFAULT '[]',
	ipv6_global   TEXT NOT NULL DEFAULT '[]',
	hostname      TEXT NOT NULL DEFAULT '',
	mdns_name     TEXT NOT NULL DEFAULT '',
	mdns_model    TEXT NOT NULL DEFAULT '',
	mdns_services TEXT NOT NULL DEFAULT '[]',
	category      TEXT NOT NULL DEFAULT '',
	comment       TEXT NOT NULL DEFAULT '',
	first_seen    TEXT NOT NULL DEFAULT '',
	last_seen     TEXT NOT NULL DEFAULT ''
);
-- Last good read from the eero router (see eero.go), replaced wholesale on
-- every refresh so it is there at startup before the first cloud round trip.
CREATE TABLE IF NOT EXISTS eero_clients (
	mac           TEXT PRIMARY KEY,
	name          TEXT NOT NULL DEFAULT '',
	hostname      TEXT NOT NULL DEFAULT '',
	lease_ip      TEXT NOT NULL DEFAULT '',
	reserved      INTEGER NOT NULL DEFAULT 0,
	reserved_ip   TEXT NOT NULL DEFAULT '',
	reserved_name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL DEFAULT ''
);
-- Presence history (see presence.go). bucket is a 5-minute index from the
-- Unix epoch. presence: host <key> was seen in <bucket>. scans: the scanner
-- ran in <bucket>, so absence from presence there means the host was down.
CREATE TABLE IF NOT EXISTS presence (
	key    TEXT NOT NULL,
	bucket INTEGER NOT NULL,
	PRIMARY KEY (key, bucket)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS presence_bucket ON presence (bucket);
CREATE TABLE IF NOT EXISTS scans (
	bucket INTEGER PRIMARY KEY
);`

// migrations brings an older `hosts` table up to the current schema. Each
// ALTER is additive and idempotent — a "duplicate column" error means the
// column already exists, which is fine, so those are ignored.
var migrations = []string{
	`ALTER TABLE hosts ADD COLUMN mdns_model TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE hosts ADD COLUMN mdns_services TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE hosts ADD COLUMN comment TEXT NOT NULL DEFAULT ''`,
}

// OpenDB opens (or creates) the SQLite database at path and ensures the schema
// exists.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// A single connection avoids "database is locked" under the write-through
	// pattern; load is short and writes are infrequent.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	// Apply additive migrations for databases created by an earlier schema.
	// A "duplicate column name" error just means the column already exists.
	for _, m := range migrations {
		if _, err := db.Exec(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			db.Close()
			return nil, fmt.Errorf("migrate: %w", err)
		}
	}
	return &DB{db: db}, nil
}

func (d *DB) Close() error { return d.db.Close() }

// Load reads every persisted host back into memory.
func (d *DB) Load() ([]Host, error) {
	rows, err := d.db.Query(`SELECT key, mac, vendor, ipv4, secondary_ips,
		ipv6_local, ipv6_global, hostname, mdns_name, mdns_model, mdns_services,
		category, comment, first_seen, last_seen
		FROM hosts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Host
	for rows.Next() {
		var (
			h                                      Host
			ipv4, secondary, ipv6Local, ipv6Global string
			mdnsServices, firstSeen, lastSeen      string
		)
		if err := rows.Scan(&h.Key, &h.MAC, &h.Vendor, &ipv4, &secondary,
			&ipv6Local, &ipv6Global, &h.Hostname, &h.MDNSName, &h.MDNSModel,
			&mdnsServices, &h.Category, &h.Comment, &firstSeen, &lastSeen); err != nil {
			return nil, err
		}
		h.IPv4 = decodeList(ipv4)
		h.SecondaryIPs = decodeList(secondary)
		h.IPv6Local = decodeList(ipv6Local)
		h.IPv6Global = decodeList(ipv6Global)
		h.MDNSServices = decodeList(mdnsServices)
		h.FirstSeen = decodeTime(firstSeen)
		h.LastSeen = decodeTime(lastSeen)
		out = append(out, h)
	}
	return out, rows.Err()
}

// SaveHost write-through upserts a single host record.
func (d *DB) SaveHost(h Host) error {
	_, err := d.db.Exec(`
		INSERT INTO hosts (key, mac, vendor, ipv4, secondary_ips, ipv6_local,
			ipv6_global, hostname, mdns_name, mdns_model, mdns_services, category,
			comment, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			mac=excluded.mac, vendor=excluded.vendor, ipv4=excluded.ipv4,
			secondary_ips=excluded.secondary_ips, ipv6_local=excluded.ipv6_local,
			ipv6_global=excluded.ipv6_global, hostname=excluded.hostname,
			mdns_name=excluded.mdns_name, mdns_model=excluded.mdns_model,
			mdns_services=excluded.mdns_services, category=excluded.category,
			comment=excluded.comment,
			first_seen=excluded.first_seen, last_seen=excluded.last_seen`,
		h.Key, h.MAC, h.Vendor, encodeList(h.IPv4), encodeList(h.SecondaryIPs),
		encodeList(h.IPv6Local), encodeList(h.IPv6Global), h.Hostname, h.MDNSName,
		h.MDNSModel, encodeList(h.MDNSServices), h.Category, h.Comment,
		encodeTime(h.FirstSeen), encodeTime(h.LastSeen))
	return err
}

// DeleteHost removes a host by key. Used when a record is re-keyed from an IP
// to a newly-learned MAC, so the stale IP-keyed row does not linger.
func (d *DB) DeleteHost(key string) error {
	if _, err := d.db.Exec(`DELETE FROM presence WHERE key = ?`, key); err != nil {
		return err
	}
	_, err := d.db.Exec(`DELETE FROM hosts WHERE key = ?`, key)
	return err
}

// MarkSeen records that host key was seen in bucket.
func (d *DB) MarkSeen(key string, bucket int64) error {
	_, err := d.db.Exec(`INSERT OR IGNORE INTO presence (key, bucket) VALUES (?, ?)`, key, bucket)
	return err
}

// MarkScanned records that the scanner ran in bucket.
func (d *DB) MarkScanned(bucket int64) error {
	_, err := d.db.Exec(`INSERT OR IGNORE INTO scans (bucket) VALUES (?)`, bucket)
	return err
}

// RenamePresence moves a host's history from one key to another, used when an
// IP-keyed record is folded into its MAC-keyed one. Buckets both keys already
// have stay with the destination; the source's copies are left for
// DeleteHost to remove.
func (d *DB) RenamePresence(from, to string) error {
	if from == "" || to == "" || from == to {
		return nil
	}
	_, err := d.db.Exec(`UPDATE OR IGNORE presence SET key = ? WHERE key = ?`, to, from)
	return err
}

// PrunePresence drops history from before bucket.
func (d *DB) PrunePresence(before int64) error {
	if _, err := d.db.Exec(`DELETE FROM presence WHERE bucket < ?`, before); err != nil {
		return err
	}
	_, err := d.db.Exec(`DELETE FROM scans WHERE bucket < ?`, before)
	return err
}

// Presence returns the scanned buckets in [from, to) and, per host key, the
// buckets it was seen in. An empty key returns every host.
func (d *DB) Presence(key string, from, to int64) ([]int64, map[string][]int64, error) {
	var scanned []int64
	rows, err := d.db.Query(`SELECT bucket FROM scans WHERE bucket >= ? AND bucket < ? ORDER BY bucket`, from, to)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var b int64
		if err := rows.Scan(&b); err != nil {
			rows.Close()
			return nil, nil, err
		}
		scanned = append(scanned, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	q := `SELECT key, bucket FROM presence WHERE bucket >= ? AND bucket < ?`
	args := []any{from, to}
	if key != "" {
		q += ` AND key = ?`
		args = append(args, key)
	}
	rows, err = d.db.Query(q+` ORDER BY key, bucket`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	seen := make(map[string][]int64)
	for rows.Next() {
		var k string
		var b int64
		if err := rows.Scan(&k, &b); err != nil {
			return nil, nil, err
		}
		seen[k] = append(seen[k], b)
	}
	return scanned, seen, rows.Err()
}

// SaveAll upserts every host and prunes any rows whose key is no longer present
// (a full reconciliation, useful on shutdown).
func (d *DB) SaveAll(hosts []Host) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	keys := make([]string, 0, len(hosts))
	for _, h := range hosts {
		keys = append(keys, h.Key)
		if _, err := tx.Exec(`
			INSERT INTO hosts (key, mac, vendor, ipv4, secondary_ips, ipv6_local,
				ipv6_global, hostname, mdns_name, mdns_model, mdns_services, category,
				comment, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET
				mac=excluded.mac, vendor=excluded.vendor, ipv4=excluded.ipv4,
				secondary_ips=excluded.secondary_ips, ipv6_local=excluded.ipv6_local,
				ipv6_global=excluded.ipv6_global, hostname=excluded.hostname,
				mdns_name=excluded.mdns_name, mdns_model=excluded.mdns_model,
				mdns_services=excluded.mdns_services, category=excluded.category,
				comment=excluded.comment,
				first_seen=excluded.first_seen, last_seen=excluded.last_seen`,
			h.Key, h.MAC, h.Vendor, encodeList(h.IPv4), encodeList(h.SecondaryIPs),
			encodeList(h.IPv6Local), encodeList(h.IPv6Global), h.Hostname, h.MDNSName,
			h.MDNSModel, encodeList(h.MDNSServices), h.Category, h.Comment,
			encodeTime(h.FirstSeen), encodeTime(h.LastSeen)); err != nil {
			return err
		}
	}

	// Prune rows that are no longer in the live set.
	if len(keys) > 0 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
		args := make([]any, len(keys))
		for i, k := range keys {
			args[i] = k
		}
		if _, err := tx.Exec(`DELETE FROM hosts WHERE key NOT IN (`+placeholders+`)`, args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func encodeList(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func decodeList(s string) []string {
	if s == "" || s == "[]" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil
	}
	return out
}

func encodeTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}

func decodeTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// SaveEero replaces the stored eero overlay with info, read at time at.
func (d *DB) SaveEero(info map[string]EeroInfo, at time.Time) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM eero_clients`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO eero_clients (mac, name, hostname,
		lease_ip, reserved, reserved_ip, reserved_name) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for mac, i := range info {
		if _, err := stmt.Exec(mac, i.Name, i.Hostname, i.LeaseIP, i.Reserved,
			i.ReservedIP, i.ReservedName); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('eero_updated_at', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, encodeTime(at)); err != nil {
		return err
	}
	return tx.Commit()
}

// LoadEero returns the stored eero overlay and when it was read. An empty map
// and zero time mean nothing has been stored yet.
func (d *DB) LoadEero() (map[string]EeroInfo, time.Time, error) {
	rows, err := d.db.Query(`SELECT mac, name, hostname, lease_ip, reserved,
		reserved_ip, reserved_name FROM eero_clients`)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	out := make(map[string]EeroInfo)
	for rows.Next() {
		var mac string
		var i EeroInfo
		if err := rows.Scan(&mac, &i.Name, &i.Hostname, &i.LeaseIP, &i.Reserved,
			&i.ReservedIP, &i.ReservedName); err != nil {
			return nil, time.Time{}, err
		}
		out[mac] = i
	}
	if err := rows.Err(); err != nil {
		return nil, time.Time{}, err
	}
	var at string
	err = d.db.QueryRow(`SELECT value FROM meta WHERE key = 'eero_updated_at'`).Scan(&at)
	if err != nil && err != sql.ErrNoRows {
		return nil, time.Time{}, err
	}
	return out, decodeTime(at), nil
}
