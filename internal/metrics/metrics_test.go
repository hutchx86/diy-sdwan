package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler_ExposesSyncCounters(t *testing.T) {
	RecordSync("site-x", "ok")
	RecordSync("site-x", "error")
	RecordSync("site-y", "paused")

	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	body, _ := io.ReadAll(rec.Result().Body)
	text := string(body)
	for _, want := range []string{
		"sdwand_up 1",
		"sdwand_site_sync_total",
		`result="ok",site="site-x"`,
		`result="paused",site="site-y"`,
		"sdwand_site_last_sync_timestamp_seconds",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics output missing %q; got:\n%s", want, text)
		}
	}
}
