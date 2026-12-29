package chainsaw

import (
	"strings"
	"testing"
)

func TestTheReadmeListsEveryTest(t *testing.T) {
	readme := string(readTestFile(t, "README.md"))
	for _, name := range discoverTests(t) {
		if !strings.Contains(readme, "| ["+name+"](tests/"+name+") |") {
			t.Errorf("README.md does not list %s", name)
		}
	}
}
