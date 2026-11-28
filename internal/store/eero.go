package store

import "time"

// EeroInfo is what the eero router knows about a client, keyed by MAC. It is
// an overlay refreshed from the eero cloud on its own cadence, never persisted:
// the router is the source of truth and is re-read at startup.
type EeroInfo struct {
	Name         string `json:"name,omitempty"`          // eero's display name (user-set nickname or DHCP hostname)
	Hostname     string `json:"hostname,omitempty"`      // DHCP hostname the client sent
	LeaseIP      string `json:"lease_ip,omitempty"`      // current DHCP lease
	Reserved     bool   `json:"reserved,omitempty"`      // has a DHCP reservation
	ReservedIP   string `json:"reserved_ip,omitempty"`   // the reserved address
	ReservedName string `json:"reserved_name,omitempty"` // the reservation's description
}

// EeroStatus reports the health of the eero overlay for the UI.
type EeroStatus struct {
	Enabled      bool      `json:"enabled"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
	Error        string    `json:"error,omitempty"`
	Clients      int       `json:"clients"`
	Reservations int       `json:"reservations"`
}

// EeroPersister is implemented by a Persister that can also store the eero
// overlay, so it survives a restart.
type EeroPersister interface {
	SaveEero(info map[string]EeroInfo, at time.Time) error
}

// RestoreEero loads a previously stored overlay at startup. Unlike SetEero it
// does not write it back.
func (s *Store) RestoreEero(info map[string]EeroInfo, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eero = info
	s.eeroStatus.UpdatedAt = at
	s.eeroStatus.Clients, s.eeroStatus.Reservations = counts(info)
}

func counts(info map[string]EeroInfo) (clients, reserved int) {
	for _, i := range info {
		if i.Reserved {
			reserved++
		}
	}
	return len(info), reserved
}

// EnableEero marks the overlay as configured so the UI can tell "off" from
// "not loaded yet".
func (s *Store) EnableEero() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eeroStatus.Enabled = true
}

// SetEero replaces the overlay with a fresh read from the router and, when the
// persister supports it, stores it. It returns the persist error, if any; the
// in-memory overlay is updated regardless.
func (s *Store) SetEero(info map[string]EeroInfo, at time.Time) error {
	clients, reserved := counts(info)
	s.mu.Lock()
	s.eero = info
	s.eeroStatus = EeroStatus{Enabled: true, UpdatedAt: at, Clients: clients, Reservations: reserved}
	p, _ := s.persister.(EeroPersister)
	s.mu.Unlock()

	// Persist outside the lock, like host writes. info is not mutated after
	// this call, so sharing it with the reader side is safe.
	if p != nil {
		return p.SaveEero(info, at)
	}
	return nil
}

// SetEeroError records a failed refresh. The last good overlay is kept, so a
// transient cloud outage doesn't blank the reservation markers.
func (s *Store) SetEeroError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eeroStatus.Enabled = true
	s.eeroStatus.Error = err.Error()
}

// EeroStatus returns the overlay's current health.
func (s *Store) EeroStatus() EeroStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.eeroStatus
}
