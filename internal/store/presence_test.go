package store

import (
	"testing"
	"time"
)

func TestPresenceRoundTrip(t *testing.T) {
	db := openTempDB(t)
	s := New()
	s.SetPersister(db)

	// Ten minutes past an hour boundary, so the window below is easy to read.
	now := time.Date(2026, 12, 1, 12, 10, 0, 0, time.UTC)
	hour := now.Add(-70 * time.Minute) // 11:00, the start of the previous hour

	// The scanner covered all twelve buckets of 11:00-12:00 and the first two
	// of 12:00 (12:00, 12:05).
	for i := 0; i < 14; i++ {
		at := hour.Add(time.Duration(i)*PresenceBucket + time.Minute)
		s.MarkScanned(at)
		s.MarkScanned(at) // repeats in one bucket are free
	}
	// up: seen in every bucket. flappy: seen only in the first six of 11:00.
	for i := 0; i < 14; i++ {
		at := hour.Add(time.Duration(i)*PresenceBucket + 2*time.Minute)
		s.Upsert(Observation{MAC: "aa:00:00:00:00:01", IPv4: []string{"192.168.7.1"}, Seen: at})
		s.Upsert(Observation{MAC: "aa:00:00:00:00:01", IPv4: []string{"192.168.7.1"}, Seen: at.Add(time.Second)})
		if i < 6 {
			s.Upsert(Observation{MAC: "aa:00:00:00:00:02", IPv4: []string{"192.168.7.2"}, Seen: at})
		}
	}

	w, err := s.Presence("", now, 2*time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Scanned) != 2 || !w.Start.Equal(hour) {
		t.Fatalf("window = start %v, %d slots; want start %v, 2 slots", w.Start, len(w.Scanned), hour)
	}
	if w.Scanned[0] != 12 || w.Scanned[1] != 2 {
		t.Errorf("scanned = %v, want [12 2]", w.Scanned)
	}
	if got := w.Hosts["aa:00:00:00:00:01"].Seen; got[0] != 12 || got[1] != 2 {
		t.Errorf("up seen = %v, want [12 2]", got)
	}
	if got := w.Hosts["aa:00:00:00:00:02"].Seen; got[0] != 6 || got[1] != 0 {
		t.Errorf("flappy seen = %v, want [6 0]", got)
	}

	// One host at bucket resolution.
	w, err = s.Presence("aa:00:00:00:00:02", now, time.Hour, PresenceBucket)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Hosts) != 1 || len(w.Scanned) != 12 {
		t.Fatalf("single-host window: %d hosts, %d slots", len(w.Hosts), len(w.Scanned))
	}
}

// An IP-keyed orphan folded into its MAC record takes its history along.
func TestPresenceFollowsRekey(t *testing.T) {
	db := openTempDB(t)
	s := New()
	s.SetPersister(db)
	at := time.Now().Add(-time.Hour)
	s.MarkScanned(at)
	s.Upsert(Observation{IPv4: []string{"192.168.7.9"}, Seen: at})
	s.Upsert(Observation{MAC: "aa:00:00:00:00:09", IPv4: []string{"192.168.7.9"}})

	w, err := s.Presence("", time.Now(), 2*time.Hour, PresenceBucket)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := w.Hosts["192.168.7.9"]; ok {
		t.Errorf("orphan key still has history: %v", w.Hosts)
	}
	total := 0
	for _, n := range w.Hosts["aa:00:00:00:00:09"].Seen {
		total += n
	}
	if total != 2 {
		t.Errorf("MAC host seen in %d buckets, want 2 (the orphan's + its own)", total)
	}
}
