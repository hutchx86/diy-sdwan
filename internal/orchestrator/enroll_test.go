package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentURL(t *testing.T) {
	got, err := EnrollmentURL("https://orch.example/api/v1/report")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://orch.example/api/v1/enroll" {
		t.Fatalf("URL = %q", got)
	}
	if _, err := EnrollmentURL("https://orch.example/not-a-report"); err == nil {
		t.Fatal("accepted a report URL with the wrong path")
	}
}

func TestRedeemEnrollment(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/enroll" {
			t.Errorf("path = %q", r.URL.Path)
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body.Token != "diyoe_test_token" {
			t.Errorf("token = %q", body.Token)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"schema":"diy.enroll/v1",
			"project":{"id":"p1","name":"switch","kind":"diy-sdwan"},
			"report_endpoint":"` + serverURL(r) + `/api/v1/report",
			"report_key":"diyo_report",
			"control_key":"diyo_control",
			"interval_seconds":15
		}`))
	}))
	defer server.Close()

	out, err := RedeemEnrollment(context.Background(),
		server.URL+"/api/v1/report", "diyoe_test_token", "",
		HTTPPrivate, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if out.ReportKey != "diyo_report" || out.ControlKey != "diyo_control" ||
		out.IntervalSeconds != 15 {
		t.Fatalf("enrollment = %+v", out)
	}
}

func serverURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func TestRedeemEnrollmentRejectsBadTokenAndSchema(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"schema":"wrong"}`))
	}))
	defer server.Close()

	if _, err := RedeemEnrollment(context.Background(),
		server.URL+"/api/v1/report", "not-a-token", "", HTTPPrivate, time.Second); err == nil {
		t.Fatal("accepted a bad token")
	}
	if _, err := RedeemEnrollment(context.Background(),
		server.URL+"/api/v1/report", "diyoe_bad", "", HTTPPrivate, time.Second); err == nil ||
		!strings.Contains(err.Error(), "schema") {
		t.Fatalf("wrong schema error = %v", err)
	}
}
