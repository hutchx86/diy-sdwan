package passwordauth

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	// maxFailures failed logins from one client within failureWindow block
	// further attempts from it until the window ends. Generous enough for an
	// operator mistyping, far too few for guessing a real password.
	maxFailures   = 10
	failureWindow = 15 * time.Minute
	// maxTrackedClients bounds the limiter's memory. When it is full of
	// clients still inside their window, new clients are refused too, which
	// fails closed under a many-address attack instead of growing without
	// limit.
	maxTrackedClients = 4096
)

// failureLimiter counts failed logins per client address. The address is the
// direct TCP peer: behind a reverse proxy every client shares the proxy's
// address and therefore one budget, so a burst of bad guesses also locks out
// the operator until the window ends. The proxy can rate limit per client
// itself if that matters.
type failureLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	clients map[string]*failureRecord
}

type failureRecord struct {
	count int
	start time.Time
}

func newFailureLimiter() *failureLimiter {
	return &failureLimiter{now: time.Now, clients: make(map[string]*failureRecord)}
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// attempt reports whether key may try a login now, and if so counts the try
// as a failure until succeed clears it. Checking and counting happen under one
// lock, before the password is hashed, so parallel requests cannot all pass
// the check while none has been counted yet.
func (l *failureLimiter) attempt(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	rec, ok := l.clients[key]
	if ok && now.Sub(rec.start) < failureWindow {
		if rec.count >= maxFailures {
			return false
		}
		rec.count++
		return true
	}
	if !ok && len(l.clients) >= maxTrackedClients {
		l.pruneLocked(now)
		if len(l.clients) >= maxTrackedClients {
			return false
		}
	}
	l.clients[key] = &failureRecord{count: 1, start: now}
	return true
}

// succeed clears key's failures after a correct login.
func (l *failureLimiter) succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.clients, key)
}

func (l *failureLimiter) pruneLocked(now time.Time) {
	for k, rec := range l.clients {
		if now.Sub(rec.start) >= failureWindow {
			delete(l.clients, k)
		}
	}
}
