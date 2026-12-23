package operator

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestUpsertConditionBoundsAnOversizedMessage(t *testing.T) {
	conds := upsertCondition(nil, metav1.Condition{Type: ConditionReconciled, Message: strings.Repeat("é", maxConditionMessageBytes)})
	got := conds[0].Message
	if len(got) > maxConditionMessageBytes {
		t.Errorf("message is %d bytes, want at most %d", len(got), maxConditionMessageBytes)
	}
	if !utf8.ValidString(got) {
		t.Error("the cut split a rune")
	}
	if !strings.HasSuffix(got, truncatedConditionSuffix) {
		t.Errorf("a cut message does not say so: %q", got[len(got)-32:])
	}
}

func TestUpsertConditionKeepsAMessageWithinTheBound(t *testing.T) {
	msg := strings.Repeat("x", maxConditionMessageBytes)
	if got := upsertCondition(nil, metav1.Condition{Type: ConditionReconciled, Message: msg})[0].Message; got != msg {
		t.Errorf("a message of exactly %d bytes was changed", maxConditionMessageBytes)
	}
}

func TestCrossNamespaceDeniedMessageStaysSmallForThousandsOfNamespaces(t *testing.T) {
	denied := make([]string, 0, 2000)
	for i := range 2000 {
		denied = append(denied, fmt.Sprintf("customer-workload-namespace-%04d", i))
	}
	msg := crossNamespaceDeniedMessage("tenant", denied, nil)
	if strings.Contains(msg, "customer-workload") {
		t.Errorf("a namespace matched only by label was named: %.200s", msg)
	}
	if !strings.Contains(msg, "2000 namespace(s) excluded") {
		t.Errorf("message does not count the excluded namespaces: %q", msg)
	}
}
