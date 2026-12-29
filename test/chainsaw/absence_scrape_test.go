package chainsaw

import (
	"path/filepath"
	"regexp"
	"testing"
)

var swallowedScrape = regexp.MustCompile(`(?s)scrape\(\) \{[^}]*/metrics"[^\n]*\|\| true`)

func TestNoScrapeHidesASilentAgent(t *testing.T) {
	for _, name := range discoverTests(t) {
		path := filepath.Join(testsDir, name, "chainsaw-test.yaml")
		if swallowedScrape.Match(readTestFile(t, path)) {
			t.Errorf("%s swallows a failed scrape, so a check that a series is absent passes when no agent "+
				"answered; use lib/scrape-agent-metrics.sh", path)
		}
	}
}
