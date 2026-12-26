package stacktrace

import "testing"

func TestTheScopeHoldingMostGivesUpItsLeastRecentlyUsed(t *testing.T) {
	c := newFairCache[int, string](4, 0)
	c.put("quiet", 1, "q", 1)
	for i := 1; i <= 3; i++ {
		c.put("busy", i, "b", 1)
	}
	c.get("busy", 1)
	c.put("busy", 4, "b", 1)
	if _, ok := c.get("busy", 2); ok {
		t.Error("the least recently used entry of the busy scope was kept")
	}
	for scope, key := range map[string]int{"quiet": 1, "busy": 1} {
		if _, ok := c.get(scope, key); !ok {
			t.Errorf("%s lost %d", scope, key)
		}
	}
	if c.entries != 4 || c.cost != 4 {
		t.Errorf("holds %d entries of cost %d", c.entries, c.cost)
	}
}

func TestTheCostBoundEvictsFromTheCostliestScope(t *testing.T) {
	c := newFairCache[int, string](100, 10)
	c.put("many", 1, "", 1)
	c.put("many", 2, "", 1)
	c.put("large", 1, "", 8)
	c.put("many", 3, "", 1)
	if _, ok := c.get("large", 1); ok || len(c.scopes) != 1 || c.cost != 3 {
		t.Errorf("large kept %v, %d scopes, cost %d", ok, len(c.scopes), c.cost)
	}
}

func TestAReplacedValueIsChargedOnceAndAnOversizedOneNotKept(t *testing.T) {
	c := newFairCache[int, string](10, 10)
	c.put("a", 1, "old", 9)
	c.put("a", 1, "new", 4)
	if v, _ := c.get("a", 1); v != "new" || c.cost != 4 || c.entries != 1 {
		t.Errorf("value %q cost %d entries %d", v, c.cost, c.entries)
	}
	c.put("a", 1, "huge", 11)
	if _, ok := c.get("a", 1); ok || c.cost != 0 || len(c.scopes) != 0 {
		t.Error("an oversized value was kept, or its predecessor's cost was")
	}
	none := newFairCache[int, string](0, 0)
	none.put("a", 1, "x", 1)
	if none.entries != 0 {
		t.Error("a cache of no entries kept one")
	}
}

func TestEquallyLargeScopesAreEvictedInNameOrder(t *testing.T) {
	for range 20 {
		c := newFairCache[int, string](2, 0)
		c.put("b", 1, "", 1)
		c.put("a", 1, "", 1)
		c.put("c", 1, "", 1)
		if _, ok := c.get("a", 1); ok {
			t.Fatal("eviction depends on map order")
		}
	}
}
