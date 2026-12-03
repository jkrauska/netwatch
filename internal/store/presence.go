package store

import "time"

// Presence history: which hosts were seen in which time bucket, plus which
// buckets the scanner actually ran in. A bucket the scanner covered but a host
// was not seen in is downtime; a bucket the scanner did not cover (paused,
// stopped, restarting) is a gap, which is not the same thing.
//
// Buckets are PresenceBucket wide and counted from the Unix epoch, so bucket n
// covers [n*width, (n+1)*width). Each host costs at most one row per bucket.

// PresenceBucket is the resolution of the presence history.
const PresenceBucket = 5 * time.Minute

// PresenceRetention is how long presence rows are kept before pruning.
const PresenceRetention = 14 * 24 * time.Hour

// BucketOf returns the bucket index containing t.
func BucketOf(t time.Time) int64 { return t.Unix() / int64(PresenceBucket/time.Second) }

// BucketStart returns the start time of bucket b.
func BucketStart(b int64) time.Time {
	return time.Unix(b*int64(PresenceBucket/time.Second), 0)
}

// PresencePersister is implemented by a Persister that can record presence
// history. It is optional: without one, no history is kept.
type PresencePersister interface {
	MarkSeen(key string, bucket int64) error
	MarkScanned(bucket int64) error
	RenamePresence(from, to string) error
	PrunePresence(before int64) error
	Presence(key string, from, to int64) (scanned []int64, seen map[string][]int64, err error)
}

// markSeenLocked reports whether key needs a presence row for bucket b and
// records that it now has one. Must hold s.mu.
func (s *Store) markSeenLocked(key string, b int64) bool {
	if s.lastSeenBucket == nil {
		s.lastSeenBucket = make(map[string]int64)
	}
	if s.lastSeenBucket[key] == b {
		return false
	}
	s.lastSeenBucket[key] = b
	return true
}

func (s *Store) presencePersister() PresencePersister {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pp, _ := s.persister.(PresencePersister)
	return pp
}

// MarkScanned records that the scanner was running during the bucket holding
// t. Call it at the start and end of every scan pass. Once per hour of
// buckets it also prunes history older than PresenceRetention.
func (s *Store) MarkScanned(t time.Time) {
	pp := s.presencePersister()
	if pp == nil {
		return
	}
	b := BucketOf(t)
	s.mu.Lock()
	dup := s.lastScanBucket == b
	s.lastScanBucket = b
	prune := !dup && s.lastPrune != b/12
	if prune {
		s.lastPrune = b / 12
	}
	s.mu.Unlock()
	if dup {
		return
	}
	_ = pp.MarkScanned(b)
	if prune {
		_ = pp.PrunePresence(BucketOf(t.Add(-PresenceRetention)))
	}
}

// HostPresence is one host's history over a window: the number of buckets it
// was seen in, per slot.
type HostPresence struct {
	Seen []int `json:"seen"`
}

// PresenceWindow is presence history resampled into equal slots. For slot i,
// Scanned[i] is how many buckets in it the scanner covered and Hosts[k].Seen[i]
// how many of those the host was seen in. Uptime for the slot is
// Seen/Scanned; Scanned == 0 means no data.
type PresenceWindow struct {
	Start        time.Time               `json:"start"`
	SlotSeconds  int                     `json:"slot_seconds"`
	BucketSecond int                     `json:"bucket_seconds"`
	Scanned      []int                   `json:"scanned"`
	Hosts        map[string]HostPresence `json:"hosts"`
}

// Presence returns history for the window [now-span, now) in slots of width
// slot (rounded to whole buckets). An empty key returns every host.
func (s *Store) Presence(key string, now time.Time, span, slot time.Duration) (PresenceWindow, error) {
	per := int64(slot / PresenceBucket)
	if per < 1 {
		per = 1
	}
	nSlots := int64(span / (time.Duration(per) * PresenceBucket))
	if nSlots < 1 {
		nSlots = 1
	}
	end := BucketOf(now) + 1 // include the current, partial bucket
	// Align slot boundaries to multiples of per so slots stay put between
	// refreshes instead of sliding by one bucket at a time.
	end = (end + per - 1) / per * per
	from := end - nSlots*per

	w := PresenceWindow{
		Start:        BucketStart(from),
		SlotSeconds:  int(per) * int(PresenceBucket/time.Second),
		BucketSecond: int(PresenceBucket / time.Second),
		Scanned:      make([]int, nSlots),
		Hosts:        map[string]HostPresence{},
	}
	pp := s.presencePersister()
	if pp == nil {
		return w, nil
	}
	scanned, seen, err := pp.Presence(key, from, end)
	if err != nil {
		return w, err
	}
	for _, b := range scanned {
		w.Scanned[(b-from)/per]++
	}
	for k, buckets := range seen {
		hp := HostPresence{Seen: make([]int, nSlots)}
		for _, b := range buckets {
			hp.Seen[(b-from)/per]++
		}
		w.Hosts[k] = hp
	}
	return w, nil
}
