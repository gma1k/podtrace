package operator

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestPublishChecksOwnershipOnTheLiveSecretNotTheCache(t *testing.T) {
	s := secretReportSession()
	cache := fake.NewClientBuilder().WithScheme(newOperatorScheme(t)).
		WithObjects(stagedReport(s, "n1", "one")).Build()
	foreign := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "report", Namespace: s.Namespace},
		Data:       map[string][]byte{"password": []byte("hunter2")},
	}
	live := fake.NewClientBuilder().WithScheme(newOperatorScheme(t)).
		WithObjects(foreign, stagedReport(s, "n1", "one")).Build()

	err := publishSessionSecretReport(context.Background(), cache, live, s, []string{sessMoreSysNS})
	var conflict *reportObjectConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("want a reportObjectConflictError for a Secret created after the cached check, got %v", err)
	}
	var got corev1.Secret
	if err := live.Get(context.Background(), types.NamespacedName{Name: "report", Namespace: s.Namespace}, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["password"]) != "hunter2" {
		t.Error("a foreign Secret that appeared after the cached check was replaced")
	}
}

func TestApplySecretIfAdoptableLeavesARefusedSecretAlone(t *testing.T) {
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "ns"},
		Data:       map[string][]byte{"k": []byte("old")},
	}
	c := fake.NewClientBuilder().WithScheme(newOperatorScheme(t)).WithObjects(existing).Build()
	refused := errors.New("not ours")
	desired := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "ns"}, Data: map[string][]byte{"k": []byte("new")}}

	if err := applySecretIfAdoptable(context.Background(), c, c, desired, func(*corev1.Secret) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("err = %v, want the refusal", err)
	}
	var got corev1.Secret
	if err := c.Get(context.Background(), types.NamespacedName{Name: "x", Namespace: "ns"}, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["k"]) != "old" {
		t.Error("a refused Secret was changed")
	}
}

func TestApplySecretIfAdoptableCreatesWithoutAsking(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newOperatorScheme(t)).Build()
	desired := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "ns"}, Data: map[string][]byte{"k": []byte("new")}}
	asked := false

	if err := applySecretIfAdoptable(context.Background(), c, c, desired, func(*corev1.Secret) error { asked = true; return errors.New("no") }); err != nil {
		t.Fatalf("create: %v", err)
	}
	if asked {
		t.Error("there was no existing Secret to adopt, yet the check ran")
	}
}
