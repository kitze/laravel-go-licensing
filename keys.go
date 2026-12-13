// Package licensing provides a desktop licensing and activation engine:
// license key generation/normalization/masking, multi-provider (INTERNAL,
// POLAR, LEMONSQUEEZY) activate/validate/deactivate adapters, multi-seat
// machine-limit math, trial tracking & expiry calculations, HMAC magic-link
// tokens, brute-force-guarded OTP customer portal verification, desktop
// billing-state resolution, privacy config scrubbing, and Laravel for Go
// package integration.
package licensing

import (
	"crypto/rand"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// LicenseKeyAlphabet omits visually ambiguous characters (0, O, 1, I).
	LicenseKeyAlphabet   = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	MaxFingerprintLength = 256
	MaxDeviceFieldLength = 200
)

// GenerateLicenseKey generates a cryptographically random XXXX-XXXX-XXXX-XXXX key
// using LicenseKeyAlphabet.
func GenerateLicenseKey() (string, error) {
	return GenerateLicenseKeyWithOptions(4, 4, "")
}

// GenerateLicenseKeyWithOptions generates a grouped license key with an optional
// prefix (e.g. "PRO-" + 4 groups of 4 chars).
func GenerateLicenseKeyWithOptions(groups, groupLen int, prefix string) (string, error) {
	if groups <= 0 {
		groups = 4
	}
	if groupLen <= 0 {
		groupLen = 4
	}
	total := groups * groupLen
	buf := make([]byte, total)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("licensing: generate license key: %w", err)
	}
	var b strings.Builder
	b.Grow(len(prefix) + total + groups)
	if p := strings.TrimSpace(prefix); p != "" {
		b.WriteString(strings.ToUpper(p))
		if !strings.HasSuffix(p, "-") {
			b.WriteByte('-')
		}
	}
	for i := 0; i < total; i++ {
		if i > 0 && i%groupLen == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(LicenseKeyAlphabet[int(buf[i])%len(LicenseKeyAlphabet)])
	}
	return b.String(), nil
}

// NormalizeLicenseKey trims surrounding whitespace and uppercases a license key.
func NormalizeLicenseKey(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}

// MaskLicenseKeyHint produces an audit-safe hint (`ABCD…WXYZ`, or `AB…` for
// short keys) so raw license keys are never persisted in event logs.
func MaskLicenseKeyHint(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 8 {
		end := min(2, len(trimmed))
		return trimmed[:end] + "…"
	}
	return trimmed[:4] + "…" + trimmed[len(trimmed)-4:]
}

// MaskPortalLicenseKey formats a customer-portal masked key (`ABC...WXYZ` for
// hyphenated keys, `ABCD...WXYZ` for longer non-hyphenated keys).
func MaskPortalLicenseKey(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "-")
	if len(parts) >= 2 {
		first := parts[0]
		if len(first) > 3 {
			first = first[:3]
		}
		return first + "..." + parts[len(parts)-1]
	}
	if len(trimmed) <= 8 {
		return trimmed
	}
	return trimmed[:4] + "..." + trimmed[len(trimmed)-4:]
}

// DeviceInfo describes a sanitized desktop machine payload.
type DeviceInfo struct {
	Fingerprint string
	Name        string
	Model       string
	OS          string
	OSVersion   string
	AppVersion  string
}

// NormalizeFingerprint trims a device fingerprint and rejects empty or oversized values.
func NormalizeFingerprint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > MaxFingerprintLength {
		return ""
	}
	return trimmed
}

// CleanDeviceField trims, ensures valid UTF-8, and truncates a device metadata field
// to at most MaxDeviceFieldLength bytes without splitting multi-byte UTF-8 runes.
func CleanDeviceField(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		trimmed = strings.ToValidUTF8(trimmed, "")
	}
	if len(trimmed) > MaxDeviceFieldLength {
		end := MaxDeviceFieldLength
		for end > 0 && !utf8.RuneStart(trimmed[end]) {
			end--
		}
		trimmed = trimmed[:end]
	}
	return trimmed
}
