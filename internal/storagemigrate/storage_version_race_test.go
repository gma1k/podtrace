package storagemigrate

import (
	"context"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type changingCRDClient struct {
	fakeCRDClient
	gets  int
	after *apiextensionsv1.CustomResourceDefinition
}

func (c *changingCRDClient) Get(ctx context.Context, name string, opts metav1.GetOptions) (*apiextensionsv1.CustomResourceDefinition, error) {
	c.gets++
	if c.gets > 1 {
		c.crd = c.after
	}
	return c.fakeCRDClient.Get(ctx, name, opts)
}

func TestMigrateUnpinsNothingWhenTheStorageVersionMovesDuringTheRun(t *testing.T) {
	crds := &changingCRDClient{
		fakeCRDClient: fakeCRDClient{crd: testCRD("v1beta1", []string{"v1alpha1", "v1beta1", "v1"}, []string{"v1alpha1", "v1beta1"})},
		after:         testCRD("v1", []string{"v1alpha1", "v1beta1", "v1"}, []string{"v1alpha1", "v1beta1", "v1"}),
	}
	dyn := fakeDynamic(widget("ns", "a", "v1beta1"))

	res, err := Migrate(context.Background(), crds, dyn, "widgets.podtrace.io", false)
	if err == nil || !strings.Contains(err.Error(), "storage version changed from v1beta1 to v1") {
		t.Fatalf("err = %v, want the storage version change reported", err)
	}
	if crds.updates != 0 {
		t.Fatal("storedVersions was rewritten although the storage version moved")
	}
	if res.Unpinned != nil {
		t.Fatalf("Unpinned = %v, want nothing", res.Unpinned)
	}
}

func TestMigrateKeepsAVersionRecordedDuringTheRun(t *testing.T) {
	crds := &changingCRDClient{
		fakeCRDClient: fakeCRDClient{crd: testCRD("v1beta1", []string{"v1alpha1", "v1beta1", "v1"}, []string{"v1alpha1", "v1beta1"})},
		after:         testCRD("v1beta1", []string{"v1alpha1", "v1beta1", "v1"}, []string{"v1alpha1", "v1beta1", "v1"}),
	}
	dyn := fakeDynamic(widget("ns", "a", "v1beta1"))

	res, err := Migrate(context.Background(), crds, dyn, "widgets.podtrace.io", false)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if got := crds.crd.Status.StoredVersions; len(got) != 2 || got[0] != "v1beta1" || got[1] != "v1" {
		t.Fatalf("storedVersions = %v, want [v1beta1 v1]: only the stale v1alpha1 may be unpinned", got)
	}
	if len(res.Unpinned) != 1 || res.Unpinned[0] != "v1alpha1" {
		t.Fatalf("Unpinned = %v, want [v1alpha1]", res.Unpinned)
	}
}

func TestMigrateFailsWhenTheReReadCRDHasNoStorageVersion(t *testing.T) {
	broken := testCRD("v1beta1", []string{"v1alpha1", "v1beta1"}, []string{"v1alpha1", "v1beta1"})
	for i := range broken.Spec.Versions {
		broken.Spec.Versions[i].Storage = false
	}
	crds := &changingCRDClient{
		fakeCRDClient: fakeCRDClient{crd: testCRD("v1beta1", []string{"v1alpha1", "v1beta1"}, []string{"v1alpha1", "v1beta1"})},
		after:         broken,
	}

	if _, err := Migrate(context.Background(), crds, fakeDynamic(), "widgets.podtrace.io", false); err == nil {
		t.Fatal("a re-read CRD without a storage version must fail the migration")
	}
	if crds.updates != 0 {
		t.Fatal("storedVersions was rewritten from a CRD without a storage version")
	}
}
