package licensing

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	DefaultDesktopTrialDays      = 14
	DefaultAnnualDiscountPercent = 20
)

// PlanClassifier classifies numeric plan IDs into lifetime, annual, or monthly tiers.
type PlanClassifier interface {
	IsLifetime(planID int) bool
	IsAnnual(planID int) bool
}

// StaticPlanCatalog is a simple slice-backed PlanClassifier.
type StaticPlanCatalog struct {
	LifetimePlanIDs []int
	AnnualPlanIDs   []int
}

func (c StaticPlanCatalog) IsLifetime(planID int) bool {
	return slices.Contains(c.LifetimePlanIDs, planID)
}
func (c StaticPlanCatalog) IsAnnual(planID int) bool { return slices.Contains(c.AnnualPlanIDs, planID) }

// BillingSubscription carries subscription fields used to resolve DesktopBillingState.
type BillingSubscription struct {
	ID                        string
	BillingProvider           string // e.g. "Polar" or "Paddle"
	CancellationEffectiveDate *string
	CreatedAt                 *time.Time
	DisabledReason            *string
	IsLifetimeOverride        bool
	NextBillDate              *string
	ProviderEvents            []json.RawMessage
	PausedAt                  *string
	PausedFrom                *string
	PlanID                    int
	ProviderSubscriptionID    *string
	Status                    string
	UserID                    string
}

// BillingLicense describes a license attached to a desktop activation.
type BillingLicense struct {
	Lifetime     bool
	Subscription *BillingSubscription
	UserID       string
}

// BillingMembership describes a team seat membership attached to a desktop activation.
type BillingMembership struct {
	Subscription *BillingSubscription
}

// BillingTrial describes a standalone desktop trial record.
type BillingTrial struct {
	CreatedAt time.Time
}

// BillingActivation is the loaded activation context for ComputeDesktopBillingState.
type BillingActivation struct {
	License    *BillingLicense
	Membership *BillingMembership
	Trial      *BillingTrial
	UserID     string
}

func (a *BillingActivation) resolveSubscription() (*BillingSubscription, string) {
	if a == nil {
		return nil, ""
	}
	if a.License != nil && a.License.Subscription != nil {
		return a.License.Subscription, "license"
	}
	if a.Membership != nil && a.Membership.Subscription != nil {
		return a.Membership.Subscription, "membership"
	}
	return nil, ""
}

// DesktopBillingState is the resolved billing state reported to desktop apps.
type DesktopBillingState struct {
	State                 string  `json:"state"`
	Plan                  string  `json:"plan"`
	Source                string  `json:"source"`
	IsOwner               bool    `json:"isOwner"`
	PaidThrough           *string `json:"paidThrough"`
	PausedReason          *string `json:"pausedReason"`
	TrialDay              *int    `json:"trialDay"`
	TrialEndsAt           *string `json:"trialEndsAt"`
	SubscriptionID        *string `json:"subscriptionId"`
	AnnualDiscountPercent int     `json:"annualDiscountPercent"`
	UpdateURL             *string `json:"updateUrl"`
}

// BillingStateOptions customizes trial length, annual discount, and plan classification.
type BillingStateOptions struct {
	Plans                    PlanClassifier
	TrialLengthDays          int  // defaults to DefaultDesktopTrialDays (14)
	AnnualDiscountPercent    int  // defaults to DefaultAnnualDiscountPercent (20) unless AnnualDiscountPercentSet is true
	AnnualDiscountPercentSet bool // when true, distinguishes an explicit 0% annual discount from an unspecified option
}

// SubscriptionState holds the normalized state of a BillingSubscription.
type SubscriptionState struct {
	State        string
	PaidThrough  *string
	PausedReason *string
}

// ParseFlexibleDate parses common provider date formats (YYYY-MM-DD,
// YYYY-MM-DD HH:MM:SS, RFC3339, RFC3339Nano).
func ParseFlexibleDate(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		"2006-01-02",
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func hasText(s *string) bool {
	return s != nil && strings.TrimSpace(*s) != ""
}

func isPolarProvider(provider string) bool {
	return strings.EqualFold(strings.TrimSpace(provider), "Polar")
}

func toISODate(raw *string) *string {
	if !hasText(raw) {
		return nil
	}
	t, ok := ParseFlexibleDate(*raw)
	if !ok {
		return nil
	}
	s := t.Format("2006-01-02")
	return &s
}

func runningSubscriptionState(status string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "active", "past_due", "trialing":
		return status
	default:
		return "unknown"
	}
}

func isTruthyJSON(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	default:
		return true
	}
}

// LatestPausedReason inspects provider webhook events from newest to oldest to
// classify whether a paused subscription is "delinquent" or "voluntary".
func LatestPausedReason(events []json.RawMessage) *string {
	for i := len(events) - 1; i >= 0; i-- {
		var obj map[string]any
		if err := json.Unmarshal(events[i], &obj); err != nil || obj == nil {
			continue
		}
		if reason, ok := obj["paused_reason"].(string); ok && len(reason) > 0 {
			res := "voluntary"
			if reason == "delinquent" {
				res = "delinquent"
			}
			return &res
		}
		if alertName, ok := obj["alert_name"].(string); ok && alertName == "subscription_updated" {
			if !isTruthyJSON(obj["paused_at"]) {
				return nil
			}
		}
	}
	return nil
}

// StateForSubscription normalizes Polar and Paddle subscription states.
func StateForSubscription(sub *BillingSubscription) SubscriptionState {
	if sub == nil {
		return SubscriptionState{State: "none"}
	}
	status := strings.ToLower(strings.TrimSpace(sub.Status))
	paidThroughCancel := toISODate(sub.CancellationEffectiveDate)
	if isPolarProvider(sub.BillingProvider) {
		cancelled := status == "canceled" || hasText(sub.CancellationEffectiveDate)
		if cancelled {
			pt := paidThroughCancel
			if pt == nil {
				pt = toISODate(sub.NextBillDate)
			}
			return SubscriptionState{State: "deleted", PaidThrough: pt}
		}
		return SubscriptionState{
			State:       runningSubscriptionState(status),
			PaidThrough: toISODate(sub.NextBillDate),
		}
	}
	if status == "deleted" {
		return SubscriptionState{State: "deleted", PaidThrough: paidThroughCancel}
	}
	if hasText(sub.PausedAt) || status == "paused" {
		return SubscriptionState{
			State:        "paused",
			PaidThrough:  toISODate(sub.PausedFrom),
			PausedReason: LatestPausedReason(sub.ProviderEvents),
		}
	}
	return SubscriptionState{
		State:       runningSubscriptionState(status),
		PaidThrough: toISODate(sub.NextBillDate),
	}
}

func elapsedWholeDays(start, now time.Time) int {
	d := int(math.Floor(now.Sub(start).Hours() / 24.0))
	if d < 0 {
		return 0
	}
	return d
}

// ComputeDesktopBillingState resolves a user's DesktopBillingState from a license,
// subscription, team membership, or standalone trial.
func ComputeDesktopBillingState(activation *BillingActivation, opts BillingStateOptions, now time.Time) DesktopBillingState {
	trialDays := opts.TrialLengthDays
	if trialDays <= 0 {
		trialDays = DefaultDesktopTrialDays
	}
	annualDiscount := opts.AnnualDiscountPercent
	if !opts.AnnualDiscountPercentSet && annualDiscount == 0 {
		annualDiscount = DefaultAnnualDiscountPercent
	}
	if annualDiscount < 0 {
		annualDiscount = 0
	} else if annualDiscount > 100 {
		annualDiscount = 100
	}
	result := DesktopBillingState{
		AnnualDiscountPercent: annualDiscount,
		Plan:                  "none",
		Source:                "none",
		State:                 "none",
	}
	if activation == nil {
		return result
	}
	sub, subSource := activation.resolveSubscription()
	if activation.License != nil && sub == nil {
		plan := "none"
		if activation.License.Lifetime {
			plan = "lifetime"
		}
		result.IsOwner = activation.License.UserID == activation.UserID
		result.Plan = plan
		result.Source = "license"
		result.State = "active"
		return result
	}
	if sub != nil {
		isLifetime := (opts.Plans != nil && opts.Plans.IsLifetime(sub.PlanID)) ||
			sub.IsLifetimeOverride ||
			(activation.License != nil && activation.License.Lifetime)

		var subSt SubscriptionState
		if isLifetime {
			subSt = SubscriptionState{State: "active"}
		} else {
			subSt = StateForSubscription(sub)
		}

		isTrialingPolarSub := !isLifetime && isPolarProvider(sub.BillingProvider) && subSt.State == "trialing"

		result.State = subSt.State
		result.PaidThrough = subSt.PaidThrough
		result.PausedReason = subSt.PausedReason
		result.IsOwner = sub.UserID == activation.UserID
		if isLifetime {
			result.Plan = "lifetime"
		} else if opts.Plans != nil && opts.Plans.IsAnnual(sub.PlanID) {
			result.Plan = "annual"
		} else {
			result.Plan = "monthly"
		}
		result.Source = subSource
		subID := sub.ID
		result.SubscriptionID = &subID
		if isTrialingPolarSub {
			if sub.CreatedAt != nil {
				td := elapsedWholeDays(*sub.CreatedAt, now)
				result.TrialDay = &td
			}
			result.TrialEndsAt = subSt.PaidThrough
		}
		return result
	}
	if activation.Trial != nil {
		nowUTC := now.UTC()
		trialStart, trialEnd := StartTrial(TrialPolicy{TrialDays: trialDays}, activation.Trial.CreatedAt)
		trialStatus := ComputeTrialStatus(TrialPolicy{TrialDays: trialDays}, MachineTrialState{
			TrialStartedAt: &trialStart,
			TrialEndsAt:    &trialEnd,
		}, nowUTC)

		result.IsOwner = true
		result.Plan = "trial"
		result.Source = "trial"
		td := elapsedWholeDays(trialStart, nowUTC)
		if trialStatus.Expired {
			result.State = "expired"
			if td > trialDays {
				td = trialDays
			}
		} else {
			result.State = "trialing"
		}
		result.TrialDay = &td
		ends := trialEnd.Format("2006-01-02")
		result.TrialEndsAt = &ends
		return result
	}
	return result
}

// NeedsPaymentUpdate reports whether the desktop UI should prompt the subscription
// owner to update their billing method (past_due or delinquent pause).
func NeedsPaymentUpdate(state DesktopBillingState) bool {
	if !state.IsOwner || state.SubscriptionID == nil || *state.SubscriptionID == "" {
		return false
	}
	if state.State == "past_due" {
		return true
	}
	return state.State == "paused" && state.PausedReason != nil && *state.PausedReason == "delinquent"
}
