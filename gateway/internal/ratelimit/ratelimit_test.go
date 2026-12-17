package ratelimit

import (
	"testing"
	"time"
)

func TestTokenBucket(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New()
	l.Now = func() time.Time { return now }

	steps := []struct {
		name    string
		advance time.Duration
		key     string
		rpm     int
		want    bool
	}{
		{"burst 1", 0, "a", 3, true},
		{"burst 2", 0, "a", 3, true},
		{"burst 3", 0, "a", 3, true},
		{"empty", 0, "a", 3, false},
		{"other agent has own bucket", 0, "b", 3, true},
		{"not refilled yet", 10 * time.Second, "a", 3, false},
		{"refilled after 21s", 11 * time.Second, "a", 3, true},
		{"empty again", 0, "a", 3, false},
		{"unlimited", 0, "c", 0, true},
		{"rpm change resets bucket", 0, "a", 10, true},
	}
	for _, s := range steps {
		now = now.Add(s.advance)
		got, wait := l.Allow(s.key, s.rpm)
		if got != s.want {
			t.Fatalf("%s: got %v want %v", s.name, got, s.want)
		}
		if !got && wait <= 0 {
			t.Fatalf("%s: denied without retry-after", s.name)
		}
	}
}
