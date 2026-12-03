package nodespawn

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func labelledSpawnNamespace() *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: DefaultSpawnNamespace, Labels: map[string]string{LabelManagedBy: ManagedByValue}}}
}

func binding(name, role string, subjects ...rbacv1.Subject) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: DefaultSpawnNamespace},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
		Subjects:   subjects,
	}
}

func TestEnsureSpawnNamespaceRefusesALabelledNamespaceThatGrantsARequesterAdmin(t *testing.T) {
	cs := fake.NewClientset(labelledSpawnNamespace(),
		binding("admin", "admin", rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "tenant-alice"}))
	err := EnsureSpawnNamespace(context.Background(), cs, DefaultSpawnNamespace)
	if err == nil {
		t.Fatal("a namespace that binds a user as admin must not receive the node-privileged spawn pod")
	}
	for _, want := range []string{"RoleBinding admin grants admin to User tenant-alice", "--spawn-namespace=podtrace-cli"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestEnsureSpawnNamespaceRefusesGroupsAndOtherNamespacesServiceAccounts(t *testing.T) {
	for name, subject := range map[string]rbacv1.Subject{
		"group":            {Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "tenants"},
		"foreign sa":       {Kind: rbacv1.ServiceAccountKind, Namespace: "tenant-a", Name: "ci"},
		"all sa elsewhere": {Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:serviceaccounts:tenant-a"},
		"every sa":         {Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:serviceaccounts"},
	} {
		t.Run(name, func(t *testing.T) {
			cs := fake.NewClientset(labelledSpawnNamespace(), binding("grant", "edit", subject))
			if err := EnsureSpawnNamespace(context.Background(), cs, DefaultSpawnNamespace); err == nil {
				t.Fatalf("a binding to %+v was trusted", subject)
			}
		})
	}
}

func TestEnsureSpawnNamespaceAcceptsBindingsToItsOwnServiceAccounts(t *testing.T) {
	cs := fake.NewClientset(labelledSpawnNamespace(),
		binding("system:image-pullers", "system:image-puller",
			rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:serviceaccounts:" + DefaultSpawnNamespace}),
		binding("system:deployers", "system:deployer",
			rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: DefaultSpawnNamespace, Name: "deployer"}),
		binding("local", "view",
			rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: "podtrace-cli"}))
	if err := EnsureSpawnNamespace(context.Background(), cs, DefaultSpawnNamespace); err != nil {
		t.Fatalf("EnsureSpawnNamespace: %v", err)
	}
}

func TestEnsureSpawnNamespaceRefusesWhenItMayNotListBindings(t *testing.T) {
	cs := fake.NewClientset(labelledSpawnNamespace())
	cs.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"}, "", nil)
	})
	err := EnsureSpawnNamespace(context.Background(), cs, DefaultSpawnNamespace)
	if err == nil || !strings.Contains(err.Error(), "may not list the RoleBindings") {
		t.Fatalf("err = %v, want the list refusal", err)
	}
}

func TestEnsureSpawnNamespaceChecksBindingsOfARacedNamespace(t *testing.T) {
	cs := fake.NewClientset(binding("admin", "admin", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "tenant-alice"}))
	raceCreate(cs, labelledSpawnNamespace())
	if err := EnsureSpawnNamespace(context.Background(), cs, DefaultSpawnNamespace); err == nil {
		t.Fatal("a raced namespace with a foreign admin binding was trusted")
	}
}

func TestEnsureSpawnNamespaceDoesNotListBindingsOfANamespaceItCreated(t *testing.T) {
	cs := fake.NewClientset()
	if err := EnsureSpawnNamespace(context.Background(), cs, DefaultSpawnNamespace); err != nil {
		t.Fatalf("EnsureSpawnNamespace: %v", err)
	}
	for _, a := range cs.Actions() {
		if a.GetResource().Resource == "rolebindings" {
			t.Errorf("listed RoleBindings of a namespace podtrace just created")
		}
	}
}
