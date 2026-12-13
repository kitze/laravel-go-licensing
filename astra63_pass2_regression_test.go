package licensing_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	licensing "github.com/kitze/laravel-go-licensing"
	laravel "go.laravel.com"
	"go.laravel.com/config"
)

func TestPolarActivateRollsBackOnSecondaryFailureAndDisallowedProduct(t *testing.T) {
	t.Parallel()

	t.Run("secondary_503_triggers_compensating_deactivate", func(t *testing.T) {
		var mu sync.Mutex
		active := map[string]bool{}
		deactivated := []string{}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/customer-portal/license-keys/activate":
				mu.Lock()
				active["pact_503"] = true
				mu.Unlock()
				_, _ = w.Write([]byte(`{"id":"pact_503","license_key":{"benefit_id":"ben_1","status":"granted","limit_activations":1}}`))
			case "/v1/products":
				w.WriteHeader(http.StatusServiceUnavailable)
			case "/v1/customer-portal/license-keys/deactivate":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				id, _ := body["activation_id"].(string)
				mu.Lock()
				delete(active, id)
				deactivated = append(deactivated, id)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := licensing.NewPolarProvider(licensing.PolarProviderConfig{
			BaseURL:           srv.URL,
			OrganizationID:    "org_1",
			AllowedProductIDs: []string{"prod_ok"},
			HTTPClient:        srv.Client(),
		})

		res, err := p.Activate(context.Background(), licensing.ActivateRequest{
			LicenseKey: "POLAR-503",
			DeviceName: "Mac",
		})
		if !errors.Is(err, licensing.ErrUpstreamUnavailable) {
			t.Fatalf("expected ErrUpstreamUnavailable, got res=%+v err=%v", res, err)
		}
		if res.Valid {
			t.Fatalf("expected invalid result on 503 lookup, got %+v", res)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(active) != 0 {
			t.Fatalf("activation was stranded remotely: active=%v", active)
		}
		if len(deactivated) != 1 || deactivated[0] != "pact_503" {
			t.Fatalf("expected compensating deactivate for pact_503, got %v", deactivated)
		}
	})

	t.Run("secondary_503_and_rollback_503_surfaces_activation_id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/customer-portal/license-keys/activate":
				_, _ = w.Write([]byte(`{"id":"pact_stuck","license_key":{"benefit_id":"ben_1","status":"granted"}}`))
			case "/v1/products", "/v1/customer-portal/license-keys/deactivate":
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := licensing.NewPolarProvider(licensing.PolarProviderConfig{
			BaseURL:           srv.URL,
			OrganizationID:    "org_1",
			AllowedProductIDs: []string{"prod_ok"},
			HTTPClient:        srv.Client(),
		})

		res, err := p.Activate(context.Background(), licensing.ActivateRequest{
			LicenseKey: "POLAR-STUCK",
			DeviceName: "Mac",
		})
		if !errors.Is(err, licensing.ErrUpstreamUnavailable) {
			t.Fatalf("expected ErrUpstreamUnavailable, got %v", err)
		}
		if res.ActivationID != "pact_stuck" {
			t.Fatalf("expected ActivationID pact_stuck preserved for reconciliation, got %+v", res)
		}
	})

	t.Run("disallowed_product_rolls_back_activation", func(t *testing.T) {
		var deactivated atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/customer-portal/license-keys/activate":
				_, _ = w.Write([]byte(`{"id":"pact_wrong","license_key":{"benefit_id":"ben_wrong","status":"granted"}}`))
			case "/v1/customer-portal/license-keys/deactivate":
				deactivated.Add(1)
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := licensing.NewPolarProvider(licensing.PolarProviderConfig{
			BaseURL:           srv.URL,
			OrganizationID:    "org_1",
			AllowedBenefitIDs: []string{"ben_ok"},
			HTTPClient:        srv.Client(),
		})

		res, err := p.Activate(context.Background(), licensing.ActivateRequest{LicenseKey: "K1"})
		if err != nil || res.Valid || res.ErrorCode != licensing.CodeBenefitNotAllowed {
			t.Fatalf("got res=%+v err=%v, want CodeBenefitNotAllowed", res, err)
		}
		if deactivated.Load() != 1 {
			t.Fatalf("expected compensating deactivate count=1, got %d", deactivated.Load())
		}
	})

	t.Run("lemonsqueezy_disallowed_product_rolls_back_activation", func(t *testing.T) {
		var deactivated atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/licenses/activate":
				_, _ = w.Write([]byte(`{"activated":true,"license_key":{"status":"active","activation_limit":3,"activation_usage":1},"instance":{"id":"inst_wrong"},"meta":{"store_id":42,"product_id":999}}`))
			case "/v1/licenses/deactivate":
				deactivated.Add(1)
				_, _ = w.Write([]byte(`{"deactivated":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := licensing.NewLemonSqueezyProvider(licensing.LemonSqueezyProviderConfig{
			BaseURL:           srv.URL,
			StoreID:           "42",
			AllowedProductIDs: []string{"777"},
			HTTPClient:        srv.Client(),
		})

		res, err := p.Activate(context.Background(), licensing.ActivateRequest{LicenseKey: "LS-WRONG"})
		if err != nil || res.Valid || res.ErrorCode != licensing.CodeProductNotAllowed {
			t.Fatalf("got res=%+v err=%v, want CodeProductNotAllowed", res, err)
		}
		if deactivated.Load() != 1 {
			t.Fatalf("expected LemonSqueezy compensating deactivate count=1, got %d", deactivated.Load())
		}
	})
}

func TestPolar422StructuredErrorClassification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{
			name:     "genuine_activation_limit_detail",
			status:   http.StatusUnprocessableEntity,
			body:     `{"error":"NotPermitted","detail":"License key activation limit already reached."}`,
			wantCode: licensing.CodeActivationLimitReached,
		},
		{
			name:     "invalid_request_field_array",
			status:   http.StatusUnprocessableEntity,
			body:     `{"error":"RequestValidationError","detail":[{"type":"missing","loc":["body","label"],"msg":"Field required"}]}`,
			wantCode: licensing.CodeInvalidRequest,
		},
		{
			name:     "unrelated_validation_mentioning_limit",
			status:   http.StatusUnprocessableEntity,
			body:     `{"error":"RequestValidationError","detail":"Label exceeds character limit"}`,
			wantCode: licensing.CodeInvalidRequest,
		},
		{
			name:     "bad_request_invalid_payload",
			status:   http.StatusBadRequest,
			body:     `{"detail":"Invalid organization_id"}`,
			wantCode: licensing.CodeInvalidRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			p := licensing.NewPolarProvider(licensing.PolarProviderConfig{
				BaseURL:        srv.URL,
				OrganizationID: "org_1",
				HTTPClient:     srv.Client(),
			})
			res, err := p.Activate(context.Background(), licensing.ActivateRequest{LicenseKey: "K1"})
			if err != nil {
				t.Fatalf("Activate unexpected error: %v", err)
			}
			if res.Valid || res.ErrorCode != tc.wantCode {
				t.Fatalf("Activate got res=%+v, want ErrorCode=%q", res, tc.wantCode)
			}
		})
	}
}

func TestLemonSqueezyHTTPErrorSemanticsAndOptionalLimits(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		status        int
		body          string
		wantUpstream  bool
		wantErrorCode string
	}{
		{name: "400_json", status: http.StatusBadRequest, body: `{"activated":false,"error":"Missing instance_name"}`, wantErrorCode: licensing.CodeInvalidRequest},
		{name: "400_empty", status: http.StatusBadRequest, body: ``, wantErrorCode: licensing.CodeInvalidRequest},
		{name: "404_json", status: http.StatusNotFound, body: `{"activated":false,"error":"license_key not found."}`, wantErrorCode: licensing.CodeLicenseNotFound},
		{name: "404_empty", status: http.StatusNotFound, body: ``, wantErrorCode: licensing.CodeLicenseNotFound},
		{name: "404_html", status: http.StatusNotFound, body: `<html>Not Found</html>`, wantErrorCode: licensing.CodeLicenseNotFound},
		{name: "422_limit_json", status: http.StatusUnprocessableEntity, body: `{"activated":false,"error":"This license key has reached the activation limit."}`, wantErrorCode: licensing.CodeActivationLimitReached},
		{name: "422_empty", status: http.StatusUnprocessableEntity, body: ``, wantErrorCode: licensing.CodeInvalidRequest},
		{name: "429_rate_limited", status: http.StatusTooManyRequests, body: `{}`, wantUpstream: true},
		{name: "503_unavailable", status: http.StatusServiceUnavailable, body: ``, wantUpstream: true},
		{name: "200_malformed_json", status: http.StatusOK, body: `not-json`, wantUpstream: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			p := licensing.NewLemonSqueezyProvider(licensing.LemonSqueezyProviderConfig{
				BaseURL:    srv.URL,
				HTTPClient: srv.Client(),
			})
			res, err := p.Activate(context.Background(), licensing.ActivateRequest{LicenseKey: "LS-KEY"})
			if tc.wantUpstream {
				if !errors.Is(err, licensing.ErrUpstreamUnavailable) {
					t.Fatalf("expected ErrUpstreamUnavailable, got res=%+v err=%v", res, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected nil error for HTTP %d, got %v", tc.status, err)
			}
			if res.Valid || res.ErrorCode != tc.wantErrorCode {
				t.Fatalf("got res=%+v, want ErrorCode=%q", res, tc.wantErrorCode)
			}
		})
	}

	// Optional activation_limit and activation_usage pointer semantics.
	limitCases := []struct {
		name      string
		keyJSON   string
		wantLimit *int
		wantUsage *int
	}{
		{name: "omitted", keyJSON: `{"status":"active"}`, wantLimit: nil, wantUsage: nil},
		{name: "null", keyJSON: `{"status":"active","activation_limit":null,"activation_usage":null}`, wantLimit: nil, wantUsage: nil},
		{name: "explicit_zero", keyJSON: `{"status":"active","activation_limit":0,"activation_usage":0}`, wantLimit: intPtr(0), wantUsage: intPtr(0)},
		{name: "positive", keyJSON: `{"status":"active","activation_limit":5,"activation_usage":2}`, wantLimit: intPtr(5), wantUsage: intPtr(2)},
	}

	for _, tc := range limitCases {
		t.Run("limits/"+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/activate") {
					fmt.Fprintf(w, `{"activated":true,"license_key":%s,"instance":{"id":"i1"}}`, tc.keyJSON)
					return
				}
				fmt.Fprintf(w, `{"valid":true,"license_key":%s}`, tc.keyJSON)
			}))
			defer srv.Close()

			p := licensing.NewLemonSqueezyProvider(licensing.LemonSqueezyProviderConfig{
				BaseURL:    srv.URL,
				HTTPClient: srv.Client(),
			})

			act, err := p.Activate(context.Background(), licensing.ActivateRequest{LicenseKey: "K"})
			if err != nil || !act.Valid {
				t.Fatalf("Activate: res=%+v err=%v", act, err)
			}
			assertIntPtrEq(t, "Activate.MaxActivations", act.MaxActivations, tc.wantLimit)
			assertIntPtrEq(t, "Activate.ActivationsUsed", act.ActivationsUsed, tc.wantUsage)

			val, err := p.Validate(context.Background(), licensing.ValidateRequest{LicenseKey: "K", ActivationID: "i1"})
			if err != nil || !val.Valid {
				t.Fatalf("Validate: res=%+v err=%v", val, err)
			}
			assertIntPtrEq(t, "Validate.MaxActivations", val.MaxActivations, tc.wantLimit)
			assertIntPtrEq(t, "Validate.ActivationsUsed", val.ActivationsUsed, tc.wantUsage)
		})
	}
}

type failingInternalStore struct {
	err error
}

func (s failingInternalStore) FindLicense(context.Context, string, string) (*licensing.InternalLicense, error) {
	return nil, s.err
}
func (s failingInternalStore) ListActiveActivations(context.Context, string) ([]licensing.InternalActivation, error) {
	return nil, s.err
}
func (s failingInternalStore) ActivateDevice(context.Context, string, int, licensing.InternalActivation, time.Time) (string, bool, int, bool, error) {
	return "", false, 0, false, s.err
}
func (s failingInternalStore) TouchActivation(context.Context, string, time.Time) error {
	return s.err
}
func (s failingInternalStore) DeactivateActivation(context.Context, string, string, time.Time) (bool, error) {
	return false, s.err
}

func TestProviderErrorWrappingPreservesContextErrors(t *testing.T) {
	t.Parallel()

	// InternalProvider preserves context.Canceled and context.DeadlineExceeded.
	for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
		ip := licensing.NewInternalProvider(failingInternalStore{err: wantErr})
		_, err := ip.Activate(context.Background(), licensing.ActivateRequest{AppID: "a", LicenseKey: "k"})
		if !errors.Is(err, licensing.ErrUpstreamUnavailable) || !errors.Is(err, wantErr) {
			t.Fatalf("InternalProvider.Activate err=%v, want both ErrUpstreamUnavailable and %v", err, wantErr)
		}
	}

	// Slow server for Polar and LemonSqueezy cancellation & deadline tests.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	polar := licensing.NewPolarProvider(licensing.PolarProviderConfig{
		BaseURL:        srv.URL,
		OrganizationID: "org_1",
		HTTPClient:     srv.Client(),
	})
	ls := licensing.NewLemonSqueezyProvider(licensing.LemonSqueezyProviderConfig{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	})

	for _, p := range []licensing.Provider{polar, ls} {
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := p.Activate(canceledCtx, licensing.ActivateRequest{LicenseKey: "K"})
		if !errors.Is(err, licensing.ErrUpstreamUnavailable) || !errors.Is(err, context.Canceled) {
			t.Fatalf("%s canceled err=%v, want ErrUpstreamUnavailable + context.Canceled", p.Kind(), err)
		}

		deadlineCtx, cancelDeadline := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancelDeadline()
		_, err = p.Validate(deadlineCtx, licensing.ValidateRequest{LicenseKey: "K"})
		if !errors.Is(err, licensing.ErrUpstreamUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s deadline err=%v, want ErrUpstreamUnavailable + context.DeadlineExceeded", p.Kind(), err)
		}
	}
}

func TestMemoryInternalStoreMonotonicLastSeenAndIndexedHistory(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := licensing.NewMemoryInternalStore()

	t1 := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(10 * time.Minute)
	t3 := t1.Add(20 * time.Minute)

	actID, _, _, _, err := store.ActivateDevice(ctx, "lic_1", 3, licensing.InternalActivation{
		DeviceID:   "dev-1",
		DeviceName: "Mac",
	}, t2)
	if err != nil {
		t.Fatalf("ActivateDevice: %v", err)
	}

	// Out-of-order older timestamp must NOT move LastSeenAt backwards.
	if _, _, _, _, err := store.ActivateDevice(ctx, "lic_1", 3, licensing.InternalActivation{
		DeviceID:   "dev-1",
		DeviceName: "Mac",
	}, t1); err != nil {
		t.Fatalf("ActivateDevice older: %v", err)
	}
	if err := store.TouchActivation(ctx, actID, t1); err != nil {
		t.Fatalf("TouchActivation older: %v", err)
	}

	active, _ := store.ListActiveActivations(ctx, "lic_1")
	if len(active) != 1 || !active[0].LastSeenAt.Equal(t2) {
		t.Fatalf("LastSeenAt moved backwards: got %v, want %v", active[0].LastSeenAt, t2)
	}

	// Newer TouchActivation advances LastSeenAt via O(1) index.
	if err := store.TouchActivation(ctx, actID, t3); err != nil {
		t.Fatalf("TouchActivation newer: %v", err)
	}
	active, _ = store.ListActiveActivations(ctx, "lic_1")
	if len(active) != 1 || !active[0].LastSeenAt.Equal(t3) {
		t.Fatalf("LastSeenAt did not advance: got %v, want %v", active[0].LastSeenAt, t3)
	}

	// Deactivate, reactivate, and verify O(1) touch still works on reused ID.
	if ok, err := store.DeactivateActivation(ctx, "lic_1", actID, t3.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("DeactivateActivation: ok=%v err=%v", ok, err)
	}
	reID, _, _, _, err := store.ActivateDevice(ctx, "lic_1", 3, licensing.InternalActivation{DeviceID: "dev-1"}, t3.Add(2*time.Minute))
	if err != nil || reID != actID {
		t.Fatalf("reactivate expected reused ID %q, got %q err=%v", actID, reID, err)
	}
	t4 := t3.Add(5 * time.Minute)
	if err := store.TouchActivation(ctx, reID, t4); err != nil {
		t.Fatalf("TouchActivation after reactivate: %v", err)
	}
	active, _ = store.ListActiveActivations(ctx, "lic_1")
	if len(active) != 1 || !active[0].LastSeenAt.Equal(t4) {
		t.Fatalf("TouchActivation after reactivate failed: got %v, want %v", active[0].LastSeenAt, t4)
	}

	// Bounded inactive history retention when cycling many distinct devices.
	store.SetMaxInactiveHistory(10)
	for i := range 50 {
		dev := fmt.Sprintf("churn-%d", i)
		id, _, _, _, err := store.ActivateDevice(ctx, "lic_churn", 2, licensing.InternalActivation{DeviceID: dev}, t1.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatalf("churn activate %d: %v", i, err)
		}
		if ok, err := store.DeactivateActivation(ctx, "lic_churn", id, t1.Add(time.Duration(i)*time.Minute+time.Second)); err != nil || !ok {
			t.Fatalf("churn deactivate %d: ok=%v err=%v", i, ok, err)
		}
	}
	if hist := store.InactiveHistoryCount("lic_churn"); hist > 10 {
		t.Fatalf("inactive history exceeded cap 10: got %d", hist)
	}
	pruned := store.PruneInactiveActivations(t1.Add(100 * time.Minute))
	if pruned != 10 || store.InactiveHistoryCount("lic_churn") != 0 {
		t.Fatalf("PruneInactiveActivations pruned=%d remaining=%d", pruned, store.InactiveHistoryCount("lic_churn"))
	}
}

func BenchmarkMemoryInternalStoreTouchWithManyLicenses(b *testing.B) {
	ctx := context.Background()
	store := licensing.NewMemoryInternalStore()
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	var targetID string
	for i := range 2000 {
		licID := fmt.Sprintf("lic_%d", i)
		id, _, _, _, _ := store.ActivateDevice(ctx, licID, 3, licensing.InternalActivation{DeviceID: "dev"}, now)
		if i == 1999 {
			targetID = id
		}
	}

	b.ResetTimer()
	for i := range b.N {
		_ = store.TouchActivation(ctx, targetID, now.Add(time.Duration(i+1)*time.Second))
	}
}

func TestBillingStateNormalizationSourceTimezoneAndTrialExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	createdAt := now.Add(-72 * time.Hour)
	nextBill := "2026-12-20"

	// 1. Polar trial metadata consistent across casing and whitespace.
	for _, tc := range []struct {
		provider string
		status   string
	}{
		{"Polar", "trialing"},
		{"POLAR", "TRIALING"},
		{" Polar ", " TrIaLiNg "},
		{"\tpolar\n", "\ttrialing\n"},
	} {
		st := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
			License: &licensing.BillingLicense{
				Subscription: &licensing.BillingSubscription{
					ID:              "sub_trial",
					BillingProvider: tc.provider,
					Status:          tc.status,
					CreatedAt:       &createdAt,
					NextBillDate:    &nextBill,
					UserID:          "u1",
				},
			},
			UserID: "u1",
		}, licensing.BillingStateOptions{}, now)

		if st.State != "trialing" || st.TrialDay == nil || *st.TrialDay != 3 || st.TrialEndsAt == nil || *st.TrialEndsAt != "2026-12-20" {
			t.Fatalf("provider=%q status=%q got %+v", tc.provider, tc.status, st)
		}
	}

	// 2. Provider trimming & whitespace-only optional date fields.
	blank := "   "
	empty := ""
	polarCanceledBlank := licensing.StateForSubscription(&licensing.BillingSubscription{
		BillingProvider:           " Polar ",
		Status:                    "active",
		CancellationEffectiveDate: &blank,
		NextBillDate:              &nextBill,
	})
	if polarCanceledBlank.State != "active" {
		t.Fatalf("whitespace-only CancellationEffectiveDate should not cancel Polar sub: %+v", polarCanceledBlank)
	}
	paddlePausedBlank := licensing.StateForSubscription(&licensing.BillingSubscription{
		BillingProvider: "Paddle",
		Status:          "active",
		PausedAt:        &blank,
		NextBillDate:    &nextBill,
	})
	if paddlePausedBlank.State != "active" {
		t.Fatalf("whitespace-only PausedAt should not pause Paddle sub: %+v", paddlePausedBlank)
	}
	paddlePausedEmpty := licensing.StateForSubscription(&licensing.BillingSubscription{
		BillingProvider: "Paddle",
		Status:          "active",
		PausedAt:        &empty,
		NextBillDate:    &nextBill,
	})
	if paddlePausedEmpty.State != "active" {
		t.Fatalf("empty PausedAt should not pause Paddle sub: %+v", paddlePausedEmpty)
	}

	// 3. Subscription source matches the subscription actually selected.
	licSub := &licensing.BillingSubscription{ID: "sub_lic", BillingProvider: "Polar", Status: "active", UserID: "u1"}
	memSub := &licensing.BillingSubscription{ID: "sub_mem", BillingProvider: "Polar", Status: "active", UserID: "u2"}

	stLicOnly := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		License: &licensing.BillingLicense{Subscription: licSub, UserID: "u1"},
		UserID:  "u1",
	}, licensing.BillingStateOptions{}, now)
	if stLicOnly.Source != "license" || stLicOnly.SubscriptionID == nil || *stLicOnly.SubscriptionID != "sub_lic" {
		t.Fatalf("license-only got %+v", stLicOnly)
	}

	stMemOnly := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		Membership: &licensing.BillingMembership{Subscription: memSub},
		UserID:     "u1",
	}, licensing.BillingStateOptions{}, now)
	if stMemOnly.Source != "membership" || stMemOnly.SubscriptionID == nil || *stMemOnly.SubscriptionID != "sub_mem" {
		t.Fatalf("membership-only got %+v", stMemOnly)
	}

	stBothWithLicSub := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		License:    &licensing.BillingLicense{Subscription: licSub, UserID: "u1"},
		Membership: &licensing.BillingMembership{Subscription: memSub},
		UserID:     "u1",
	}, licensing.BillingStateOptions{}, now)
	if stBothWithLicSub.Source != "license" || stBothWithLicSub.SubscriptionID == nil || *stBothWithLicSub.SubscriptionID != "sub_lic" {
		t.Fatalf("both with license sub got %+v", stBothWithLicSub)
	}

	stBothOnlyMemSub := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		License:    &licensing.BillingLicense{Subscription: nil, UserID: "u1"},
		Membership: &licensing.BillingMembership{Subscription: memSub},
		UserID:     "u1",
	}, licensing.BillingStateOptions{}, now)
	if stBothOnlyMemSub.Source != "membership" || stBothOnlyMemSub.SubscriptionID == nil || *stBothOnlyMemSub.SubscriptionID != "sub_mem" {
		t.Fatalf("license without sub + membership sub must report Source=membership, got %+v", stBothOnlyMemSub)
	}

	// 4. Standalone trial end date is UTC-consistent across caller timezones & DST transitions.
	trialStart := time.Date(2026, 3, 1, 0, 30, 0, 0, time.UTC) // spans US spring-forward DST on 2026-03-08
	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		nyLoc = time.FixedZone("EST", -5*3600)
	}
	locs := []*time.Location{
		time.UTC,
		time.FixedZone("UTC-8", -8*3600),
		time.FixedZone("UTC+9", 9*3600),
		nyLoc,
	}
	evalInstant := trialStart.Add(24 * time.Hour)
	for _, loc := range locs {
		st := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
			Trial:  &licensing.BillingTrial{CreatedAt: trialStart},
			UserID: "u_trial",
		}, licensing.BillingStateOptions{TrialLengthDays: 14}, evalInstant.In(loc))
		if st.TrialEndsAt == nil || *st.TrialEndsAt != "2026-03-15" {
			t.Fatalf("loc %v: TrialEndsAt=%v, want 2026-03-15", loc, st.TrialEndsAt)
		}
	}

	// 5. Expired standalone trials report State="expired", not "trialing".
	trialEnd := trialStart.Add(14 * 24 * time.Hour)
	beforeEnd := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		Trial: &licensing.BillingTrial{CreatedAt: trialStart},
	}, licensing.BillingStateOptions{TrialLengthDays: 14}, trialEnd.Add(-time.Second))
	if beforeEnd.State != "trialing" || beforeEnd.TrialDay == nil || *beforeEnd.TrialDay != 13 {
		t.Fatalf("before expiry got %+v", beforeEnd)
	}

	atEnd := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		Trial: &licensing.BillingTrial{CreatedAt: trialStart},
	}, licensing.BillingStateOptions{TrialLengthDays: 14}, trialEnd)
	if atEnd.State != "expired" || atEnd.TrialDay == nil || *atEnd.TrialDay != 14 {
		t.Fatalf("at expiry got %+v", atEnd)
	}

	afterEnd := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		Trial: &licensing.BillingTrial{CreatedAt: trialStart},
	}, licensing.BillingStateOptions{TrialLengthDays: 14}, trialEnd.Add(10*24*time.Hour))
	if afterEnd.State != "expired" || afterEnd.TrialDay == nil || *afterEnd.TrialDay != 14 {
		t.Fatalf("days after expiry got %+v", afterEnd)
	}

	// 6. Explicit 0% annual discount and range clamping.
	if got := licensing.ComputeDesktopBillingState(nil, licensing.BillingStateOptions{}, now).AnnualDiscountPercent; got != 20 {
		t.Fatalf("unspecified discount = %d, want 20", got)
	}
	if got := licensing.ComputeDesktopBillingState(nil, licensing.BillingStateOptions{AnnualDiscountPercent: 0, AnnualDiscountPercentSet: true}, now).AnnualDiscountPercent; got != 0 {
		t.Fatalf("explicit 0%% discount = %d, want 0", got)
	}
	if got := licensing.ComputeDesktopBillingState(nil, licensing.BillingStateOptions{AnnualDiscountPercent: 35}, now).AnnualDiscountPercent; got != 35 {
		t.Fatalf("custom 35%% discount = %d, want 35", got)
	}
	if got := licensing.ComputeDesktopBillingState(nil, licensing.BillingStateOptions{AnnualDiscountPercent: -10}, now).AnnualDiscountPercent; got != 0 {
		t.Fatalf("negative discount = %d, want 0", got)
	}
	if got := licensing.ComputeDesktopBillingState(nil, licensing.BillingStateOptions{AnnualDiscountPercent: 150}, now).AnnualDiscountPercent; got != 100 {
		t.Fatalf("over-100 discount = %d, want 100", got)
	}
}

func TestCalculateSeatDetailsActivatedAllMachines(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		in      licensing.SeatInput
		wantAll bool
	}{
		{
			name: "one_seat_partial_machine_capacity",
			in: licensing.SeatInput{
				Seats:                 1,
				OwnerActivations:      1,
				LicenseActivations:    1,
				MaxActivationsPerUser: 3,
			},
			wantAll: false,
		},
		{
			name: "one_seat_exact_machine_capacity_license",
			in: licensing.SeatInput{
				Seats:                 1,
				OwnerActivations:      3,
				LicenseActivations:    3,
				MaxActivationsPerUser: 3,
			},
			wantAll: true,
		},
		{
			name: "one_seat_exact_machine_capacity_owner_only",
			in: licensing.SeatInput{
				Seats:                 1,
				OwnerActivations:      3,
				MaxActivationsPerUser: 3,
			},
			wantAll: true,
		},
		{
			name: "two_seats_partial_capacity",
			in: licensing.SeatInput{
				Seats:                  2,
				MemberCount:            1,
				OwnerActivations:       2,
				TotalMemberActivations: 3,
				LicenseActivations:     2,
				MaxActivationsPerUser:  3,
			},
			wantAll: false,
		},
		{
			name: "two_seats_exact_capacity",
			in: licensing.SeatInput{
				Seats:                  2,
				MemberCount:            1,
				OwnerActivations:       3,
				TotalMemberActivations: 3,
				LicenseActivations:     3,
				MaxActivationsPerUser:  3,
			},
			wantAll: true,
		},
		{
			name: "two_seats_exceeded_capacity",
			in: licensing.SeatInput{
				Seats:                  2,
				MemberCount:            1,
				OwnerActivations:       3,
				TotalMemberActivations: 4,
				LicenseActivations:     3,
				MaxActivationsPerUser:  3,
			},
			wantAll: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := licensing.CalculateSeatDetails(tc.in)
			if d.ActivatedAllMachines != tc.wantAll {
				t.Fatalf("ActivatedAllMachines = %v, want %v (details=%+v)", d.ActivatedAllMachines, tc.wantAll, d)
			}
		})
	}
}

func TestPortalStoreLimiterAndFailureTrackerExpirationCleanup(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cur := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return cur }

	store := licensing.NewMemoryPortalStore()
	store.SetClock(clock)

	// Save expired OTPs and sessions, plus one valid session.
	_ = store.SaveOTP(ctx, "app", "old@example.com", "123456", cur.Add(5*time.Minute))
	_ = store.SaveOTP(ctx, "app", "consumed@example.com", "654321", cur.Add(30*time.Minute))
	if ok, _ := store.ConsumeOTP(ctx, "app", "consumed@example.com", "654321", cur); !ok {
		t.Fatal("expected ConsumeOTP to succeed")
	}
	_ = store.SaveSession(ctx, "app", "old@example.com", "session:sha256:old", cur.Add(5*time.Minute))
	_ = store.SaveSession(ctx, "app", "live@example.com", "session:sha256:live", cur.Add(2*time.Hour))

	// Advance clock past 5m TTL and trigger opportunistic cleanup via an unrelated SaveOTP.
	cur = cur.Add(10 * time.Minute)
	_ = store.SaveOTP(ctx, "app", "fresh@example.com", "999999", cur.Add(10*time.Minute))

	// Subsequent explicit Cleanup should find 0 expired items because opportunistic sweep already purged them!
	if leftover := store.Cleanup(cur); leftover != 0 {
		t.Fatalf("expected opportunistic sweep to remove all expired portal entries, leftover=%d", leftover)
	}
	// Live session must remain valid.
	if email, ok, err := store.LookupSession(ctx, "app", []string{"session:sha256:live"}, cur); err != nil || !ok || email != "live@example.com" {
		t.Fatalf("live session lost after cleanup: email=%q ok=%v err=%v", email, ok, err)
	}

	// SlidingWindowLimiter opportunistic cleanup.
	lim := licensing.NewSlidingWindowLimiter(2, 10*time.Minute)
	lim.SetClock(clock)
	lim.Allow("k1")
	lim.Allow("k2")
	cur = cur.Add(15 * time.Minute)
	lim.Allow("k3") // triggers sweep
	if leftover := lim.Cleanup(); leftover != 0 {
		t.Fatalf("expected limiter opportunistic sweep to purge expired keys, leftover=%d", leftover)
	}

	// FailureTracker opportunistic cleanup.
	ft := licensing.NewFailureTracker(3, 10*time.Minute)
	ft.SetClock(clock)
	ft.RecordFailure("u1")
	ft.RecordFailure("u2")
	cur = cur.Add(15 * time.Minute)
	ft.RecordFailure("u3") // triggers sweep
	if leftover := ft.Cleanup(); leftover != 0 {
		t.Fatalf("expected failure tracker opportunistic sweep to purge expired keys, leftover=%d", leftover)
	}
}

func TestCleanDeviceFieldUTF8Truncation(t *testing.T) {
	t.Parallel()

	prefix := strings.Repeat("a", licensing.MaxDeviceFieldLength-1)
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"cjk_boundary", prefix + "漢"},
		{"accent_boundary", prefix + "é"},
		{"emoji_boundary", prefix + "🚀"},
		{"invalid_utf8_bytes", "Mac\xff\xfeBook"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := licensing.CleanDeviceField(tc.input)
			if !utf8.ValidString(got) {
				t.Fatalf("CleanDeviceField returned invalid UTF-8: %q", got)
			}
			if len(got) > licensing.MaxDeviceFieldLength {
				t.Fatalf("CleanDeviceField exceeded byte limit: len=%d > %d", len(got), licensing.MaxDeviceFieldLength)
			}
		})
	}
}

func TestDateHelpersRejectTrailingInvalidContent(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	if got := licensing.DaysUntilUTCDate("2026-12-10", now); got != 3 {
		t.Fatalf("valid date DaysUntilUTCDate = %d, want 3", got)
	}
	if got := licensing.DaysUntilUTCDate("2026-12-10T18:30:00Z", now); got != 3 {
		t.Fatalf("valid RFC3339 DaysUntilUTCDate = %d, want 3", got)
	}
	if got := licensing.DaysUntilUTCDate("2026-02-30", now); got != 0 {
		t.Fatalf("invalid calendar date DaysUntilUTCDate = %d, want 0", got)
	}
	if got := licensing.DaysUntilUTCDate("2026-12-10garbage", now); got != 0 {
		t.Fatalf("trailing garbage DaysUntilUTCDate = %d, want 0", got)
	}

	if got := licensing.FormatDisplayDate("2026-12-11"); got != "December 11, 2026" {
		t.Fatalf("valid date FormatDisplayDate = %q", got)
	}
	if got := licensing.FormatDisplayDate("2026-12-11T08:00:00Z"); got != "December 11, 2026" {
		t.Fatalf("valid RFC3339 FormatDisplayDate = %q", got)
	}
	if got := licensing.FormatDisplayDate("2026-02-30"); got != "2026-02-30" {
		t.Fatalf("invalid calendar date FormatDisplayDate = %q", got)
	}
	if got := licensing.FormatDisplayDate("2026-12-11-trailing"); got != "2026-12-11-trailing" {
		t.Fatalf("trailing garbage FormatDisplayDate = %q", got)
	}
}

func TestPackageConfigReflectsResolvedServices(t *testing.T) {
	t.Parallel()

	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})

	// Auto-constructed services.
	autoPkg := licensing.New()
	appAuto, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{autoPkg},
	})
	if err != nil {
		t.Fatalf("laravel.New auto: %v", err)
	}
	defer appAuto.Close()
	if autoPkg.Engine() == nil || autoPkg.Portal() == nil {
		t.Fatal("auto-constructed services must not be nil")
	}
	if autoPkg.Config().Engine != autoPkg.Engine() {
		t.Fatal("Config().Engine must match auto-constructed Engine()")
	}
	if autoPkg.Config().Portal != autoPkg.Portal() {
		t.Fatal("Config().Portal must match auto-constructed Portal()")
	}

	// Explicitly supplied services.
	customEng := licensing.NewEngine()
	customPortal := licensing.NewPortalManager(licensing.PortalConfig{})
	explicitPkg := licensing.New(func(cfg *licensing.Config) {
		cfg.Engine = customEng
		cfg.Portal = customPortal
	})
	appExplicit, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{explicitPkg},
	})
	if err != nil {
		t.Fatalf("laravel.New explicit: %v", err)
	}
	defer appExplicit.Close()
	if explicitPkg.Engine() != customEng || explicitPkg.Config().Engine != customEng {
		t.Fatal("Config().Engine and Engine() must match explicit Engine")
	}
	if explicitPkg.Portal() != customPortal || explicitPkg.Config().Portal != customPortal {
		t.Fatal("Config().Portal and Portal() must match explicit Portal")
	}
}

func intPtr(v int) *int { return &v }

func assertIntPtrEq(t *testing.T, name string, got, want *int) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Fatalf("%s = %d, want nil", name, *got)
		}
		return
	}
	if got == nil || *got != *want {
		t.Fatalf("%s = %v, want %d", name, got, *want)
	}
}
