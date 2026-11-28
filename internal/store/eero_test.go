package store

import (
	"errors"
	"testing"
	"time"
)

func TestEeroOverlay(t *testing.T) {
	s := New()
	s.Upsert(Observation{MAC: "aa:bb:cc:dd:ee:01", IPv4: []string{"192.168.7.5"}})
	s.Upsert(Observation{MAC: "aa:bb:cc:dd:ee:02", IPv4: []string{"192.168.7.6"}})
	s.Upsert(Observation{IPv4: []string{"192.168.7.7"}}) // no MAC: never matched

	s.SetEero(map[string]EeroInfo{
		"aa:bb:cc:dd:ee:01": {Name: "thing", Reserved: true, ReservedIP: "192.168.7.5"},
		"ff:ff:ff:ff:ff:ff": {Reserved: true},
	}, time.Now())

	byIP := map[string]Host{}
	for _, h := range s.Snapshot() {
		byIP[h.IPv4[0]] = h
	}
	if e := byIP["192.168.7.5"].Eero; e == nil || !e.Reserved || e.Name != "thing" {
		t.Errorf("reserved host overlay = %+v", e)
	}
	if e := byIP["192.168.7.6"].Eero; e != nil {
		t.Errorf("unknown-to-eero host got overlay %+v", e)
	}
	if e := byIP["192.168.7.7"].Eero; e != nil {
		t.Errorf("MAC-less host got overlay %+v", e)
	}
	if st := s.EeroStatus(); st.Clients != 2 || st.Reservations != 2 || st.Error != "" {
		t.Errorf("status = %+v", st)
	}

	// A failed refresh keeps the last good overlay.
	s.SetEeroError(errors.New("cloud down"))
	if st := s.EeroStatus(); st.Error != "cloud down" || st.Reservations != 2 {
		t.Errorf("status after error = %+v", st)
	}
	for _, h := range s.Snapshot() {
		if h.IPv4[0] == "192.168.7.5" && h.Eero == nil {
			t.Error("overlay dropped after a failed refresh")
		}
	}
}
