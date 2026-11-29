package events

import "testing"

func TestCacheCommandKeepsTheLeadingWordOnly(t *testing.T) {
	for _, tc := range []struct{ details, want string }{
		{"get", "get"},
		{"get memc.sess.key.0f3a9c", "get"},
		{"  HGETALL user:42", "HGETALL"},
		{"set\nsecond line", "set"},
		{"del\tkey", "del"},
		{"GET\xffkey", "GET"},
		{"", ""},
	} {
		if got := CacheCommand(tc.details); got != tc.want {
			t.Errorf("CacheCommand(%q) = %q, want %q", tc.details, got, tc.want)
		}
	}
}

func TestOnlyAMemcachedEventCanBeACacheMiss(t *testing.T) {
	for _, tc := range []struct {
		event Event
		want  bool
	}{
		{Event{Type: EventMemcachedCmd, TCPState: MemcachedMissBit}, true},
		{Event{Type: EventMemcachedCmd}, false},
		{Event{Type: EventRedisCmd, TCPState: MemcachedMissBit}, false},
	} {
		if got := tc.event.IsCacheMiss(); got != tc.want {
			t.Errorf("IsCacheMiss(%v, %#x) = %v, want %v", tc.event.Type, tc.event.TCPState, got, tc.want)
		}
	}
}
