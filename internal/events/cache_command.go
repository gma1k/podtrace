package events

import "strings"

// MemcachedMissBit is set in TCPState of an EventMemcachedCmd whose key was
// not found (MEMCACHED_NOTFOUND): a successful lookup, not an error.
const MemcachedMissBit uint32 = 0x1

// IsCacheMiss reports whether e is a Memcached get or delete of an absent key.
func (e *Event) IsCacheMiss() bool {
	return e.Type == EventMemcachedCmd && e.TCPState&MemcachedMissBit != 0
}

// CacheCommand returns the leading command word of a Redis or Memcached
// event's Details, after any leading whitespace.
func CacheCommand(details string) string {
	details = strings.TrimLeft(details, " \t")
	for i := 0; i < len(details); i++ {
		if c := details[i]; c <= 0x20 || c >= 0x7f {
			return details[:i]
		}
	}
	return details
}
