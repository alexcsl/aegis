package gate

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Auth enforces X-Aegis-Key using length-invariant SHA-256 comparison
// and blocks IPs that exceed 10 failed attempts per minute.
// behindProxy must be true to trust X-Forwarded-For for IP extraction; when false
// only RemoteAddr is used, preventing spoofed XFF from bypassing the rate limiter.
func Auth(apiKey string, behindProxy bool) func(http.Handler) http.Handler {
	hashed := sha256sum(apiKey)
	limiter := newIPLimiter(10, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r, behindProxy)
			if limiter.isBlocked(ip) {
				WriteError(w, http.StatusTooManyRequests, "too many failed auth attempts")
				return
			}
			provided := r.Header.Get("X-Aegis-Key")
			if subtle.ConstantTimeCompare(sha256sum(provided), hashed) != 1 {
				limiter.record(ip)
				slog.Warn("auth failure", "ip", ip)
				WriteError(w, http.StatusUnauthorized, "invalid or missing api key")
				return
			}
			limiter.reset(ip)
			next.ServeHTTP(w, r)
		})
	}
}

// sha256sum returns the SHA-256 digest of s as a byte slice.
// Hashing before ConstantTimeCompare prevents length-based side-channel leakage.
func sha256sum(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// clientIP extracts the client IP used for rate limiting. When behindProxy is true
// it uses the last X-Forwarded-For entry, the only one appended by the trusted
// reverse proxy; earlier entries are supplied by the client and can be forged.
func clientIP(r *http.Request, behindProxy bool) string {
	if behindProxy {
		fwd := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		if ip := strings.TrimSpace(fwd[strings.LastIndex(fwd, ",")+1:]); ip != "" {
			return ip
		}
	}
	addr := r.RemoteAddr
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx]
	}
	return addr
}

// ipLimiter tracks failed auth attempts per IP within a rolling window.
type ipLimiter struct {
	mu      sync.Mutex
	entries map[string]*ipEntry
	max     int
	window  time.Duration
}

type ipEntry struct {
	count     int
	windowEnd time.Time
}

func newIPLimiter(max int, window time.Duration) *ipLimiter {
	return &ipLimiter{
		entries: make(map[string]*ipEntry),
		max:     max,
		window:  window,
	}
}

func (l *ipLimiter) record(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok || time.Now().After(e.windowEnd) {
		// Cap the map to prevent unbounded memory growth under a flood of distinct IPs.
		if !ok && len(l.entries) >= 10_000 {
			return
		}
		l.entries[ip] = &ipEntry{count: 1, windowEnd: time.Now().Add(l.window)}
		return
	}
	e.count++
}

func (l *ipLimiter) isBlocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok {
		return false
	}
	if time.Now().After(e.windowEnd) {
		delete(l.entries, ip)
		return false
	}
	return e.count >= l.max
}

func (l *ipLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

// WriteError writes a JSON error body with the given status.
func WriteError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
