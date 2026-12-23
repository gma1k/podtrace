package operator

import (
	"context"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// liveOnCacheMiss reads through the manager cache and, when the cache does
// not hold the object, from the API server.
type liveOnCacheMiss struct {
	client.Client
	live client.Reader
}

func (c liveOnCacheMiss) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	if !apierrors.IsNotFound(err) {
		return err
	}
	return c.live.Get(ctx, key, obj, opts...)
}

// withLiveReads returns the client a CreateOrUpdate of a label-cached kind
// writes through.
func withLiveReads(c client.Client, live client.Reader) client.Client {
	if live == nil {
		return c
	}
	return liveOnCacheMiss{Client: c, live: live}
}
