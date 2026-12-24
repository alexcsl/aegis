package gate

import (
	"regexp"
	"strings"
)

// sanitize recursively redacts known sensitive keys and secret-looking values from arg maps.
func sanitize(args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if isSensitiveKey(k) {
			out[k] = "[redacted]"
		} else {
			out[k] = sanitizeValue(v)
		}
	}
	return out
}

func sanitizeValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return sanitize(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = sanitizeValue(item)
		}
		return out
	case string:
		return scrubSecretValues(val)
	default:
		return v
	}
}

// Compiled regexes for value-level secret detection.
var (
	reAWSKey  = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reJWT     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	rePrivKey = regexp.MustCompile(`-----BEGIN`)
)

// scrubSecretValues replaces recognisable secret patterns inside a string value.
func scrubSecretValues(s string) string {
	if rePrivKey.MatchString(s) {
		return "[redacted-private-key]"
	}
	s = reAWSKey.ReplaceAllString(s, "[redacted-aws-key]")
	s = reJWT.ReplaceAllString(s, "[redacted-jwt]")
	return s
}

var sensitiveKeyFragments = []string{
	"password", "passwd", "pwd",
	"token", "apikey", "api_key",
	"secret", "key",
	"auth", "authorization",
	"credential",
	"private",
	"bearer",
	"cookie",
	"session",
	"pin", "otp",
	"signature",
	"jwt",
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(k)
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}
