package licensing

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	DefaultTrialEndingLeadDays    = 3
	DefaultTrialWinbackWindowDays = 2
	DefaultPlanGraceDuration      = 3 * 24 * time.Hour
)

// TrialPolicy defines machine trial and offline revalidation parameters.
type TrialPolicy struct {
	TrialDays        int `json:"trial_days"`
	OfflineGraceDays int `json:"offline_grace_days"`
	RevalidationDays int `json:"revalidation_days"`
}

// MachineTrialState stores a machine's trial window and block status.
type MachineTrialState struct {
	TrialStartedAt *time.Time
	TrialEndsAt    *time.Time
	Blocked        bool
	BlockedReason  string
}

// TrialStatus is the computed trial snapshot returned to desktop clients.
type TrialStatus struct {
	Enabled   bool       `json:"enabled"`
	Days      int        `json:"days"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	EndsAt    *time.Time `json:"ends_at,omitempty"`
	DaysLeft  int        `json:"days_left"`
	Active    bool       `json:"active"`
	Expired   bool       `json:"expired"`
}

// ComputeTrialStatus calculates remaining days (ceiling), active, and expired flags.
func ComputeTrialStatus(policy TrialPolicy, state MachineTrialState, now time.Time) TrialStatus {
	enabled := policy.TrialDays > 0
	out := TrialStatus{
		Enabled:   enabled,
		Days:      policy.TrialDays,
		StartedAt: state.TrialStartedAt,
		EndsAt:    state.TrialEndsAt,
	}
	if state.TrialEndsAt == nil {
		if enabled {
			out.DaysLeft = policy.TrialDays
		}
		return out
	}
	rem := state.TrialEndsAt.Sub(now)
	if rem <= 0 {
		out.Expired = true
		out.DaysLeft = 0
	} else {
		out.Active = true
		out.DaysLeft = int(math.Ceil(rem.Hours() / 24.0))
	}
	return out
}

// StartTrial returns the UTC start and end timestamps for a newly started trial.
func StartTrial(policy TrialPolicy, now time.Time) (startedAt, endsAt time.Time) {
	s := now.UTC()
	days := max(0, policy.TrialDays)
	return s, s.Add(time.Duration(days) * 24 * time.Hour)
}

// ExtendTrial extends a trial by days from the later of currentEndsAt or now.
func ExtendTrial(currentEndsAt *time.Time, days int, now time.Time) time.Time {
	base := now.UTC()
	if currentEndsAt != nil && currentEndsAt.UTC().After(base) {
		base = currentEndsAt.UTC()
	}
	return base.Add(time.Duration(days) * 24 * time.Hour)
}

var (
	machineSuffixRe     = regexp.MustCompile(`(?i)\.(?:local|lan|home)$`)
	isoDateOnlyPrefixRe = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})`)
)

// TrialEndingTargetDate returns today (UTC) + leadDays formatted as YYYY-MM-DD.
func TrialEndingTargetDate(now time.Time, leadDays int) string {
	if leadDays <= 0 {
		leadDays = DefaultTrialEndingLeadDays
	}
	d := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	return d.AddDate(0, 0, leadDays).Format("2006-01-02")
}

// TrialWinbackTargetDates returns [today .. today+windowDays] (UTC) formatted as YYYY-MM-DD.
func TrialWinbackTargetDates(now time.Time, windowDays int) []string {
	if windowDays < 0 {
		windowDays = DefaultTrialWinbackWindowDays
	}
	base := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	dates := make([]string, 0, windowDays+1)
	for offset := 0; offset <= windowDays; offset++ {
		dates = append(dates, base.AddDate(0, 0, offset).Format("2006-01-02"))
	}
	return dates
}

// DaysUntilUTCDate returns non-negative whole days from today (UTC) until isoDate (YYYY-MM-DD).
func DaysUntilUTCDate(isoDate string, now time.Time) int {
	m := isoDateOnlyPrefixRe.FindStringSubmatch(strings.TrimSpace(isoDate))
	if len(m) != 4 {
		return 0
	}
	target, err := time.Parse("2006-01-02", m[1]+"-"+m[2]+"-"+m[3])
	if err != nil {
		return 0
	}
	today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	days := int(math.Round(target.Sub(today).Hours() / 24.0))
	if days < 0 {
		return 0
	}
	return days
}

// FormatDisplayDate formats YYYY-MM-DD as "December 11, 2026".
func FormatDisplayDate(isoDate string) string {
	m := isoDateOnlyPrefixRe.FindStringSubmatch(strings.TrimSpace(isoDate))
	if len(m) != 4 {
		return isoDate
	}
	t, err := time.Parse("2006-01-02", m[1]+"-"+m[2]+"-"+m[3])
	if err != nil {
		return isoDate
	}
	return t.UTC().Format("January 2, 2006")
}

// CleanMachineLabel strips trailing .local/.lan/.home suffixes and rejects "localhost".
func CleanMachineLabel(raw string) string {
	cleaned := strings.TrimSpace(machineSuffixRe.ReplaceAllString(strings.TrimSpace(raw), ""))
	if cleaned == "" || strings.EqualFold(cleaned, "localhost") {
		return ""
	}
	return cleaned
}

// MachineActivation records an activation timestamp and machine name.
type MachineActivation struct {
	CreatedAt   time.Time
	MachineName string
}

// LatestMachineName returns the most recently activated non-empty clean machine label.
func LatestMachineName(activations []MachineActivation) string {
	if len(activations) == 0 {
		return ""
	}
	ordered := make([]MachineActivation, len(activations))
	copy(ordered, activations)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].CreatedAt.After(ordered[j].CreatedAt)
	})
	for _, item := range ordered {
		if label := CleanMachineLabel(item.MachineName); label != "" {
			return label
		}
	}
	return ""
}

// IsEntitlementActive reports whether a subscription/plan entitlement is active
// given its status, optional currentPeriodEnd, and grace period.
func IsEntitlementActive(status string, currentPeriodEnd *time.Time, grace time.Duration, now time.Time) bool {
	if !strings.EqualFold(strings.TrimSpace(status), "active") {
		return false
	}
	if currentPeriodEnd == nil {
		return true
	}
	if grace < 0 {
		grace = 0
	}
	return currentPeriodEnd.Add(grace).After(now)
}

// SignPlanMetadata signs (userID, plan, interval) with HMAC-SHA256 to prevent
// checkout metadata tampering across payment webhooks.
func SignPlanMetadata(userID, plan, interval, secret string) string {
	payload := fmt.Sprintf("plan:v1|%s|%s|%s", userID, plan, interval)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyPlanSignature verifies a SignPlanMetadata HMAC-SHA256 hex signature in constant time.
func VerifyPlanSignature(userID, plan, interval, signature, secret string) bool {
	if signature == "" || secret == "" {
		return false
	}
	expected := SignPlanMetadata(userID, plan, interval, secret)
	givenBytes, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	expBytes, _ := hex.DecodeString(expected)
	return len(givenBytes) == len(expBytes) && subtle.ConstantTimeCompare(givenBytes, expBytes) == 1
}
