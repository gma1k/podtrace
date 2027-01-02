package operator

import (
	"net/http"
	"testing"
)

func TestAStoppingOperatorGivesUpItsLease(t *testing.T) {
	opts := managerOptions(DefaultOptions(), newOperatorScheme(t), http.NotFoundHandler())
	if !opts.LeaderElectionReleaseOnCancel {
		t.Error("the lease outlives the operator, so an upgraded one waits for it to expire")
	}
}
