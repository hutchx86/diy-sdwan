package routesync

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// A second route under a managed name must not survive: left alone, it keeps
// carrying traffic after the peer is disabled.
func TestReconcile_DeletesDuplicateRoutes(t *testing.T) {
	inv := hubSpokeInventory()
	f := newFakeClient()
	cf := func(site.Site) Client { return f }
	ctx := context.Background()
	if err := Reconcile(ctx, cf, inv, *inv.Find("site-a")); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, r := range f.routes {
		r.ID = ""
		f.CreateRoute(ctx, "default", r)
		f.CreateRoute(ctx, "default", r)
		break
	}

	inv.Find("site-a").DisabledPeers = []string{"site-b"}
	if err := Reconcile(ctx, cf, inv, *inv.Find("site-a")); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(f.routes) != 1 {
		t.Fatalf("got %d routes, want 1: %+v", len(f.routes), f.routes)
	}
	for _, r := range f.routes {
		if r.Enabled {
			t.Errorf("remaining route is still enabled: %+v", r)
		}
	}
}

// slowClient is safe for concurrent use and pauses after listing, so two
// unserialized reconciles would both see an empty console.
type slowClient struct {
	mu sync.Mutex
	f  *fakeClient
}

func (c *slowClient) ListRouting(ctx context.Context, s string) ([]unifi.Routing, error) {
	c.mu.Lock()
	out, err := c.f.ListRouting(ctx, s)
	c.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	return out, err
}

func (c *slowClient) CreateRoute(ctx context.Context, s string, r unifi.Routing) (unifi.Routing, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.CreateRoute(ctx, s, r)
}

func (c *slowClient) UpdateRoute(ctx context.Context, s string, r unifi.Routing) (unifi.Routing, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.UpdateRoute(ctx, s, r)
}

func (c *slowClient) DeleteRoute(ctx context.Context, s, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.DeleteRoute(ctx, s, id)
}

func (c *slowClient) ListNetworkConf(ctx context.Context, s string) ([]unifi.NetworkClientConf, error) {
	return c.f.ListNetworkConf(ctx, s)
}

func TestReconcile_ConcurrentCallsDoNotDuplicate(t *testing.T) {
	inv := hubSpokeInventory()
	c := &slowClient{f: newFakeClient()}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Reconcile(context.Background(), func(site.Site) Client { return c }, inv, *inv.Find("site-a")); err != nil {
				t.Errorf("Reconcile: %v", err)
			}
		}()
	}
	wg.Wait()
	if len(c.f.routes) != 1 {
		t.Fatalf("got %d routes, want 1", len(c.f.routes))
	}
}
