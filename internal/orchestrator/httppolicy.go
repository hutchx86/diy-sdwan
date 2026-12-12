package orchestrator

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// HTTPPolicy says when a plain-http orchestrator endpoint is accepted. Both
// the report key and the control key travel as bearer tokens, and the control
// loop executes what the orchestrator sends, so plain http hands anyone on
// the path the keys and the ability to run control actions. HTTPS is the
// default; http needs an explicit opt-in.
type HTTPPolicy string

const (
	// HTTPNever accepts https endpoints only. It is the default.
	HTTPNever HTTPPolicy = ""
	// HTTPPrivate also accepts http when the endpoint host is "localhost" or
	// a literal loopback, private (RFC 1918, fc00::/7) or shared-address // leak-allow: CIDR documentation
	// (100.64.0.0/10, used by CGNAT and Tailscale) IP. Hostnames other than // leak-allow: CIDR documentation
	// localhost are refused: what a name resolves to can change.
	HTTPPrivate HTTPPolicy = "private"
	// HTTPAny accepts http to any host. Only for a path that is already
	// authenticated and encrypted end to end by something else.
	HTTPAny HTTPPolicy = "any"
)

// ParseHTTPPolicy accepts "", "never", "off" or "https" for HTTPNever, plus
// "private" and "any".
func ParseHTTPPolicy(raw string) (HTTPPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "never", "off", "https":
		return HTTPNever, nil
	case "private":
		return HTTPPrivate, nil
	case "any", "1", "true":
		return HTTPAny, nil
	}
	return HTTPNever, fmt.Errorf("unknown http policy %q (want never, private or any)", raw)
}

// String is the name the settings page and logs show.
func (p HTTPPolicy) String() string {
	if p == HTTPNever {
		return "never"
	}
	return string(p)
}

var sharedAddressSpace = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// CheckEndpointScheme returns an error when u's scheme is not allowed under
// p. https is always allowed.
func CheckEndpointScheme(u *url.URL, p HTTPPolicy) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
	default:
		return errors.New("endpoint must use https (or http with an http policy)")
	}
	switch p {
	case HTTPAny:
		return nil
	case HTTPPrivate:
		if isPrivateHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("http endpoint host %q is not localhost or a literal loopback/private IP; use https, or set the http policy to any", u.Hostname())
	default:
		return errors.New("endpoint must use https; plain http needs the http policy set to private or any")
	}
}

func isPrivateHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || sharedAddressSpace.Contains(ip)
}
