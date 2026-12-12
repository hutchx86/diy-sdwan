package unifi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// pagedHandler serves total items 25 at a time, whatever limit is asked for,
// the way a console that caps the page size would.
func pagedHandler(total int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		data := []map[string]any{}
		for i := offset; i < total && i < offset+25; i++ {
			n := strconv.Itoa(i)
			data = append(data, map[string]any{"id": n, "name": n, "internalReference": "site-" + n})
		}
		json.NewEncoder(w).Encode(map[string]any{"totalCount": total, "data": data})
	}
}

func TestLists_ReadEveryPage(t *testing.T) {
	const total = 60
	list := pagedHandler(total)
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		// resolveSiteID needs the wanted site, which is on the last page.
		list(w, r)
	})
	ctx := context.Background()
	const ref = "site-59"

	for name, count := range map[string]func() (int, error){
		"sites":    func() (int, error) { v, err := client.Sites(ctx); return len(v), err },
		"networks": func() (int, error) { v, err := client.ListNetworks(ctx, ref); return len(v), err },
		"zones":    func() (int, error) { v, err := client.ListFirewallZones(ctx, ref); return len(v), err },
		"policies": func() (int, error) { v, err := client.ListFirewallPolicies(ctx, ref); return len(v), err },
	} {
		got, err := count()
		if err != nil || got != total {
			t.Errorf("%s: got %d items, err %v; want %d", name, got, err, total)
		}
	}
}

// A partial listing must be an error: reconciliation would otherwise create
// duplicates of the entries it could not see.
func TestLists_RejectIncompleteListing(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"no totalCount": {`{"data":[{"id":"a"}]}`, "no totalCount"},
		"short":         {`{"totalCount":5,"data":[]}`, "0 of 5"},
	} {
		client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(tc.body))
		})
		_, err := client.Sites(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}
