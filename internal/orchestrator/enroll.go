package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxEnrollmentBytes = 64 << 10

// Enrollment is the one-time token response. The token itself is never stored
// or logged; only the returned configuration leaves this function.
type Enrollment struct {
	Schema  string `json:"schema"`
	Project struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"project"`
	ReportEndpoint  string `json:"report_endpoint"`
	ReportKey       string `json:"report_key"`
	ControlKey      string `json:"control_key"`
	IntervalSeconds int    `json:"interval_seconds"`
}

// EnrollmentURL derives the enroll endpoint from the configured report URL.
func EnrollmentURL(reportEndpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(reportEndpoint))
	if err != nil {
		return "", fmt.Errorf("parsing report endpoint: %w", err)
	}
	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, "/api/v1/report") {
		return "", errors.New("report endpoint must end in /api/v1/report")
	}
	u.Path = strings.TrimSuffix(path, "/report") + "/enroll"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// RedeemEnrollment exchanges a single-use adoption token for report and control
// keys. The request uses the reporter's no-redirect TLS client and the same
// plain-HTTP policy as the report loop.
func RedeemEnrollment(ctx context.Context, reportEndpoint, token, caFile string, policy HTTPPolicy, timeout time.Duration) (Enrollment, error) {
	if !validEnrollmentToken(token) {
		return Enrollment{}, errors.New("adoption token must start with diyoe_ and contain only URL-safe characters")
	}
	u, err := url.Parse(strings.TrimSpace(reportEndpoint))
	if err != nil {
		return Enrollment{}, fmt.Errorf("parsing report endpoint: %w", err)
	}
	if u.Host == "" {
		return Enrollment{}, errors.New("report endpoint must include a host")
	}
	if err := CheckEndpointScheme(u, policy); err != nil {
		return Enrollment{}, err
	}
	enrollURL, err := EnrollmentURL(reportEndpoint)
	if err != nil {
		return Enrollment{}, err
	}
	client, err := NewHTTPClient(reportEndpoint, caFile, timeout)
	if err != nil {
		return Enrollment{}, err
	}
	body := []byte(`{"token":` + quoteJSON(token) + `}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enrollURL, bytes.NewReader(body))
	if err != nil {
		return Enrollment{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Enrollment{}, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Enrollment{}, fmt.Errorf("enrollment failed with HTTP %d", resp.StatusCode)
	}
	var out Enrollment
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEnrollmentBytes)).Decode(&out); err != nil {
		return Enrollment{}, fmt.Errorf("decode enrollment response: %w", err)
	}
	if out.Schema != "diy.enroll/v1" {
		return Enrollment{}, errors.New("enrollment response has the wrong schema")
	}
	if out.Project.Kind != "" && out.Project.Kind != "diy-sdwan" {
		return Enrollment{}, fmt.Errorf("enrollment token belongs to %s, not diy-sdwan", out.Project.Kind)
	}
	if strings.TrimSpace(out.ReportEndpoint) == "" || strings.TrimSpace(out.ReportKey) == "" {
		return Enrollment{}, errors.New("enrollment response is missing the report endpoint or key")
	}
	if !strings.HasPrefix(out.ReportKey, "diyo_") {
		return Enrollment{}, errors.New("enrollment response has an invalid report key")
	}
	return out, nil
}

func validEnrollmentToken(token string) bool {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, "diyoe_") || len(token) < len("diyoe_")+1 {
		return false
	}
	for _, r := range token[len("diyoe_"):] {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') &&
			(r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func quoteJSON(value string) string {
	b, _ := json.Marshal(value)
	return string(b)
}
