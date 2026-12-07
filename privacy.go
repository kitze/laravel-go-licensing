package licensing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

const (
	DefaultIPHashPrefix = "hmac:"
	DefaultIPHashHexLen = 32
	DefaultIPHashDomain = "ip-hash-v1"
	DefaultScrubDepth   = 20
)

// IPHasher computes privacy-preserving keyed HMAC-SHA256 hashes of IP addresses
// (`hmac:<32-hex-chars>`), normalizing IPv4-mapped IPv6 addresses (`::ffff:`)
// and remaining idempotent on already-hashed inputs.
type IPHasher struct {
	Secret string
	Domain string
	Prefix string
	HexLen int
}

// DeriveIPHashSecret derives a dedicated HMAC key from an application session secret.
func DeriveIPHashSecret(appSecret, domain string) string {
	if domain == "" {
		domain = "ip-hash-secret-v1"
	}
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(appSecret)))
	_, _ = mac.Write([]byte(domain))
	return hex.EncodeToString(mac.Sum(nil))
}

// Hash hashes an IP address. Empty strings return ""; already-prefixed values pass through.
func (h IPHasher) Hash(ip string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return ""
	}
	prefix := h.Prefix
	if prefix == "" {
		prefix = DefaultIPHashPrefix
	}
	if strings.HasPrefix(trimmed, prefix) {
		return trimmed
	}
	domain := h.Domain
	if domain == "" {
		domain = DefaultIPHashDomain
	}
	hexLen := h.HexLen
	if hexLen <= 0 || hexLen > 64 {
		hexLen = DefaultIPHashHexLen
	}
	norm := strings.TrimPrefix(strings.ToLower(trimmed), "::ffff:")
	mac := hmac.New(sha256.New, []byte(h.Secret))
	_, _ = mac.Write([]byte(domain + ":" + norm))
	return prefix + hex.EncodeToString(mac.Sum(nil))[:hexLen]
}

// --- Privacy Config Scrubber ---

var defaultSensitiveConfigKeys = map[string]bool{
	"a":              true,
	"downloads":      true,
	"globalsnippets": true,
	"l":              true,
	"llc":            true,
	"projects":       true,
}

var (
	sensitiveKeyPattern = regexp.MustCompile(`(?i)password|secret|token|api[-_]?key|geolocationapikey|cookie|license|authorization|lasturl|email|credential|private[-_]?key|downloadpath|screenshotpath|filesystempath|file[-_]?path`)
	emailPattern        = regexp.MustCompile(`(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}`)
	bearerPattern       = regexp.MustCompile(`(?i)\bBearer\s+[\w.+/=-]+`)
	jwtPattern          = regexp.MustCompile(`\beyJ[\w-]+\.[\w-]+\.[\w-]+\b`)
	posixHomePattern    = regexp.MustCompile(`(?:/Users/|/home/)[^/\s"']+`)
	windowsHomePattern  = regexp.MustCompile(`(?i)[A-Za-z]:\\Users\\[^\\\s"']+`)
)

// ScrubOptions customizes recursive config snapshot scrubbing.
type ScrubOptions struct {
	MaxDepth                 int
	ExtraSensitiveKeys       []string
	ExtraSensitiveKeyPattern *regexp.Regexp
}

// IsSensitiveConfigKey reports whether a JSON object key should be stripped from
// desktop config telemetry snapshots.
func IsSensitiveConfigKey(key string) bool {
	return defaultSensitiveConfigKeys[strings.ToLower(key)] || sensitiveKeyPattern.MatchString(key)
}

// ScrubConfigString redacts Bearer tokens, JWTs, email addresses, and OS home paths.
func ScrubConfigString(value string) string {
	s := bearerPattern.ReplaceAllString(value, "Bearer [redacted]")
	s = jwtPattern.ReplaceAllString(s, "[redacted-token]")
	s = emailPattern.ReplaceAllString(s, "[redacted-email]")
	s = posixHomePattern.ReplaceAllString(s, "[redacted-home]")
	s = windowsHomePattern.ReplaceAllString(s, "[redacted-home]")
	return s
}

// ScrubConfigSnapshot recursively strips sensitive keys and redacts tokens,
// emails, and filesystem home paths using default options (max depth 20).
func ScrubConfigSnapshot(value any) any {
	return ScrubConfigSnapshotWithOptions(value, ScrubOptions{})
}

// ScrubConfigSnapshotWithOptions scrubs value with custom depth and key rules.
func ScrubConfigSnapshotWithOptions(value any, opts ScrubOptions) any {
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultScrubDepth
	}
	extra := make(map[string]bool, len(opts.ExtraSensitiveKeys))
	for _, k := range opts.ExtraSensitiveKeys {
		extra[strings.ToLower(strings.TrimSpace(k))] = true
	}
	isSensitive := func(key string) bool {
		if IsSensitiveConfigKey(key) || extra[strings.ToLower(key)] {
			return true
		}
		return opts.ExtraSensitiveKeyPattern != nil && opts.ExtraSensitiveKeyPattern.MatchString(key)
	}
	scrubbed := scrubNode(value, 0, maxDepth, isSensitive)
	if scrubbed == nil {
		return map[string]any{}
	}
	return scrubbed
}

func scrubNode(value any, depth, maxDepth int, isSensitive func(string) bool) any {
	if depth >= maxDepth {
		return "[truncated]"
	}
	switch v := value.(type) {
	case string:
		return ScrubConfigString(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = scrubNode(item, depth+1, maxDepth, isSensitive)
		}
		return out
	case map[string]any:
		cleaned := make(map[string]any, len(v))
		for k, entry := range v {
			if !isSensitive(k) {
				cleaned[k] = scrubNode(entry, depth+1, maxDepth, isSensitive)
			}
		}
		return cleaned
	default:
		return value
	}
}
