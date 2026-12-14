package firewallsync

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

func TestReconcile_DeletesDuplicatePolicies(t *testing.T) {
	f := newFakeClient(oneZoneConsole())
	cf := func(site.Site) Client { return f }
	ctx := context.Background()
	if err := Reconcile(ctx, cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, p := range f.policies {
		p.ID = ""
		f.CreateFirewallPolicy(ctx, "default", p)
		f.CreateFirewallPolicy(ctx, "default", p)
		break
	}

	if err := Reconcile(ctx, cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(f.policies) != 1 {
		t.Fatalf("got %d policies, want 1: %+v", len(f.policies), f.policies)
	}
}

// slowClient is safe for concurrent use and pauses after listing, so two
// unserialized reconciles would both see an empty console.
type slowClient struct {
	mu sync.Mutex
	*fakeClient
}

func (c *slowClient) ListFirewallPolicies(ctx context.Context, s string) ([]unifi.FirewallPolicy, error) {
	c.mu.Lock()
	out, err := c.fakeClient.ListFirewallPolicies(ctx, s)
	c.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	return out, err
}

func (c *slowClient) CreateFirewallPolicy(ctx context.Context, s string, p unifi.FirewallPolicy) (unifi.FirewallPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakeClient.CreateFirewallPolicy(ctx, s, p)
}

func TestReconcile_ConcurrentCallsDoNotDuplicate(t *testing.T) {
	c := &slowClient{fakeClient: newFakeClient(oneZoneConsole())}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Reconcile(context.Background(), func(site.Site) Client { return c }, singleSiteInv(), spokeSite()); err != nil {
				t.Errorf("Reconcile: %v", err)
			}
		}()
	}
	wg.Wait()
	if len(c.policies) != 1 {
		t.Fatalf("got %d policies, want 1", len(c.policies))
	}
}
