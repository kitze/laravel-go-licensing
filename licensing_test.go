package licensing_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	licensing "github.com/kitze/laravel-go-licensing"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

var keyFormatRe = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)

func TestLicenseKeysNormalizationAndMasking(t *testing.T) {
	t.Parallel()

	k, err := licensing.GenerateLicenseKey()
	if err != nil {
		t.Fatalf("GenerateLicenseKey: %v", err)
	}
	if !keyFormatRe.MatchString(k) {
		t.Fatalf("key %q does not match XXXX-XXXX-XXXX-XXXX alphabet", k)
	}
	prefixed, err := licensing.GenerateLicenseKeyWithOptions(3, 4, "pro")
	if err != nil || !strings.HasPrefix(prefixed, "PRO-") {
		t.Fatalf("prefixed key failed: %q err=%v", prefixed, err)
	}
	if got := licensing.NormalizeLicenseKey("  abcd-efgh  "); got != "ABCD-EFGH" {
		t.Fatalf("NormalizeLicenseKey = %q", got)
	}
	if got := licensing.MaskLicenseKeyHint("ABCD-EFGH-JKLM-NPQR"); got != "ABCD…NPQR" {
		t.Fatalf("MaskLicenseKeyHint = %q", got)
	}
	if got := licensing.MaskLicenseKeyHint("12345"); got != "12…" {
		t.Fatalf("short MaskLicenseKeyHint = %q", got)
	}
	if got := licensing.MaskPortalLicenseKey("ABCD-EFGH-NPQR"); got != "ABC...NPQR" {
		t.Fatalf("MaskPortalLicenseKey = %q", got)
	}
	if got := licensing.NormalizeFingerprint(strings.Repeat("a", 300)); got != "" {
		t.Fatalf("oversized fingerprint must be rejected")
	}
}

func TestInternalProviderConcurrencyAndLifecycle(t *testing.T) {
	t.Parallel()

	store := licensing.NewMemoryInternalStore()
	store.PutLicense(licensing.InternalLicense{
		ID:                    "lic_1",
		AppID:                 "app_1",
		Key:                   "ABCD-EFGH-JKLM-NPQR",
		Status:                licensing.StatusActive,
		MaxActivations:        2,
		AllowUserDeactivation: true,
	})
	eng := licensing.NewEngine(licensing.NewInternalProvider(store))

	// Race 12 distinct devices against a 2-activation limit -> exactly 2 succeed.
	var okCount atomic.Int32
	var limitCount atomic.Int32
	var mu sync.Mutex
	var firstActID, firstDevID string
	var wg sync.WaitGroup
	wg.Add(12)
	for i := range 12 {
		go func(idx int) {
			defer wg.Done()
			devID := fmt.Sprintf("dev-%d", idx)
			res, err := eng.Activate(context.Background(), licensing.ProviderInternal, licensing.ActivateRequest{
				AppID:      "app_1",
				LicenseKey: "abcd-efgh-jklm-npqr",
				DeviceID:   devID,
				DeviceName: "MacBook",
				PortalURL:  "https://example.com/portal",
			})
			if err != nil {
				t.Errorf("Activate err: %v", err)
				return
			}
			if res.Valid {
				okCount.Add(1)
				mu.Lock()
				if firstActID == "" {
					firstActID = res.ActivationID
					firstDevID = devID
				}
				mu.Unlock()
			} else if res.ErrorCode == licensing.CodeActivationLimitReached {
				limitCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if okCount.Load() != 2 || limitCount.Load() != 10 {
		t.Fatalf("expected 2 successes & 10 limit errors, got ok=%d limit=%d", okCount.Load(), limitCount.Load())
	}

	// Idempotent re-activation on already-active device succeeds without consuming another slot.
	idem, err := eng.Activate(context.Background(), licensing.ProviderInternal, licensing.ActivateRequest{
		AppID:      "app_1",
		LicenseKey: "ABCD-EFGH-JKLM-NPQR",
		DeviceID:   firstDevID,
		DeviceName: "MacBook Renamed",
	})
	if err != nil || !idem.Valid || idem.ActivationID != firstActID {
		t.Fatalf("idempotent re-activation failed: res=%+v err=%v", idem, err)
	}

	// Validate matching device passes; mismatched device fails with DEVICE_MISMATCH.
	valOK, err := eng.Validate(context.Background(), licensing.ProviderInternal, licensing.ValidateRequest{
		AppID:        "app_1",
		LicenseKey:   "ABCD-EFGH-JKLM-NPQR",
		ActivationID: firstActID,
		DeviceID:     firstDevID,
	})
	if err != nil || !valOK.Valid {
		t.Fatalf("Validate failed: %+v err=%v", valOK, err)
	}
	valBad, err := eng.Validate(context.Background(), licensing.ProviderInternal, licensing.ValidateRequest{
		AppID:        "app_1",
		LicenseKey:   "ABCD-EFGH-JKLM-NPQR",
		ActivationID: firstActID,
		DeviceID:     "other-device",
	})
	if err != nil || valBad.Valid || valBad.ErrorCode != licensing.CodeDeviceMismatch {
		t.Fatalf("expected DEVICE_MISMATCH, got %+v err=%v", valBad, err)
	}

	// Deactivate frees a slot.
	deact, err := eng.Deactivate(context.Background(), licensing.ProviderInternal, licensing.DeactivateRequest{
		AppID:        "app_1",
		LicenseKey:   "ABCD-EFGH-JKLM-NPQR",
		ActivationID: firstActID,
	})
	if err != nil || !deact.Valid {
		t.Fatalf("Deactivate failed: %+v err=%v", deact, err)
	}

	// New device can now claim the freed slot.
	newAct, err := eng.Activate(context.Background(), licensing.ProviderInternal, licensing.ActivateRequest{
		AppID:      "app_1",
		LicenseKey: "ABCD-EFGH-JKLM-NPQR",
		DeviceID:   "fresh-device",
	})
	if err != nil || !newAct.Valid {
		t.Fatalf("expected activation after deactivation to succeed: %+v err=%v", newAct, err)
	}
}

func TestPolarAndLemonSqueezyAdapters(t *testing.T) {
	t.Parallel()

	var polarMu sync.Mutex
	polarVersions := map[string][]string{}
	polarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		polarMu.Lock()
		polarVersions[r.URL.Path] = append(polarVersions[r.URL.Path], r.Header.Get("Polar-Version"))
		polarMu.Unlock()
		switch r.URL.Path {
		case "/v1/customer-portal/license-keys/activate":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["key"] == "POLAR-LIMIT" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"detail":"Activation limit reached"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"pact_1","license_key":{"benefit_id":"ben_ok","status":"granted","limit_activations":3}}`))
		case "/v1/customer-portal/license-keys/validate":
			_, _ = w.Write([]byte(`{"status":"granted","benefit_id":"ben_ok","limit_activations":3}`))
		case "/v1/customer-portal/license-keys/deactivate":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/products":
			_, _ = w.Write([]byte(`{"items":[{"id":"prod_ok"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer polarSrv.Close()

	lsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/licenses/activate":
			_, _ = w.Write([]byte(`{"activated":true,"license_key":{"status":"active","activation_limit":3,"activation_usage":1},"instance":{"id":"inst_1"},"meta":{"store_id":42,"product_id":777}}`))
		case "/v1/licenses/validate":
			_, _ = w.Write([]byte(`{"valid":true,"license_key":{"status":"active","activation_limit":3,"activation_usage":1},"meta":{"store_id":42,"product_id":777}}`))
		case "/v1/licenses/deactivate":
			_, _ = w.Write([]byte(`{"deactivated":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer lsSrv.Close()

	eng := licensing.NewEngine(
		licensing.NewPolarProvider(licensing.PolarProviderConfig{
			BaseURL:           polarSrv.URL,
			AccessToken:       "polar_tok",
			OrganizationID:    "org_1",
			AllowedBenefitIDs: []string{"ben_ok"},
			AllowedProductIDs: []string{"prod_ok"},
			HTTPClient:        polarSrv.Client(),
		}),
		licensing.NewLemonSqueezyProvider(licensing.LemonSqueezyProviderConfig{
			BaseURL:           lsSrv.URL,
			StoreID:           "42",
			AllowedProductIDs: []string{"777"},
			HTTPClient:        lsSrv.Client(),
		}),
	)

	// Polar activate -> limit 422 -> validate -> deactivate
	pa, err := eng.Activate(context.Background(), licensing.ProviderPolar, licensing.ActivateRequest{LicenseKey: "POLAR-KEY", DeviceName: "Mac"})
	if err != nil || !pa.Valid || pa.ActivationID != "pact_1" {
		t.Fatalf("Polar activate failed: %+v err=%v", pa, err)
	}
	pl, err := eng.Activate(context.Background(), licensing.ProviderPolar, licensing.ActivateRequest{LicenseKey: "POLAR-LIMIT", DeviceName: "Mac"})
	if err != nil || pl.Valid || pl.ErrorCode != licensing.CodeActivationLimitReached {
		t.Fatalf("Polar 422 limit failed: %+v err=%v", pl, err)
	}
	pv, err := eng.Validate(context.Background(), licensing.ProviderPolar, licensing.ValidateRequest{LicenseKey: "POLAR-KEY", ActivationID: "pact_1"})
	if err != nil || !pv.Valid {
		t.Fatalf("Polar validate failed: %+v err=%v", pv, err)
	}
	pd, err := eng.Deactivate(context.Background(), licensing.ProviderPolar, licensing.DeactivateRequest{LicenseKey: "POLAR-KEY", ActivationID: "pact_1"})
	if err != nil || !pd.Valid {
		t.Fatalf("Polar deactivate failed: %+v err=%v", pd, err)
	}

	polarMu.Lock()
	for _, path := range []string{
		"/v1/customer-portal/license-keys/activate",
		"/v1/customer-portal/license-keys/validate",
		"/v1/customer-portal/license-keys/deactivate",
		"/v1/products",
	} {
		got := polarVersions[path]
		if len(got) == 0 {
			polarMu.Unlock()
			t.Fatalf("expected Polar request to %s, got none", path)
		}
		for i, v := range got {
			if v != "2026-10" {
				polarMu.Unlock()
				t.Fatalf("Polar %s request %d Polar-Version = %q, want %q", path, i, v, "2026-10")
			}
		}
	}
	polarMu.Unlock()

	// LemonSqueezy activate -> validate -> deactivate
	la, err := eng.Activate(context.Background(), licensing.ProviderLemonSqueezy, licensing.ActivateRequest{LicenseKey: "LS-KEY", DeviceName: "Mac"})
	if err != nil || !la.Valid || la.ActivationID != "inst_1" {
		t.Fatalf("LS activate failed: %+v err=%v", la, err)
	}
	lv, err := eng.Validate(context.Background(), licensing.ProviderLemonSqueezy, licensing.ValidateRequest{LicenseKey: "LS-KEY", ActivationID: "inst_1"})
	if err != nil || !lv.Valid {
		t.Fatalf("LS validate failed: %+v err=%v", lv, err)
	}
	ld, err := eng.Deactivate(context.Background(), licensing.ProviderLemonSqueezy, licensing.DeactivateRequest{LicenseKey: "LS-KEY", ActivationID: "inst_1"})
	if err != nil || !ld.Valid {
		t.Fatalf("LS deactivate failed: %+v err=%v", ld, err)
	}
}

func TestMultiSeatMachineLimitsAndTrials(t *testing.T) {
	t.Parallel()

	// 2 seats, 1 invited member, owner has 2 devices -> owner has 1 activation left, 0 seats left to invite.
	d := licensing.CalculateSeatDetails(licensing.SeatInput{
		Seats:                  2,
		InvitesCount:           1,
		OwnerActivations:       2,
		TotalMemberActivations: 2,
	})
	if !d.IsSeatLeftForOwner || !d.CanOwnerActivate || d.ActivationsLeftForOwner != 1 || d.TotalReservedSeats != 2 || d.SeatsLeft != 0 || d.HasSeatsLeft {
		t.Fatalf("unexpected seat details: %+v", d)
	}
	// Owner at 3 devices -> blocked!
	if licensing.CanOwnerActivateSubscription(2, 1, 0, 3, 3) {
		t.Fatal("owner at 3 devices must not be allowed a 4th")
	}
	// All seats given to members/invites -> owner blocked even with 0 devices!
	if licensing.CanOwnerActivateSubscription(2, 1, 1, 0, 3) {
		t.Fatal("owner with 0 seats left must not be allowed to activate")
	}
	if !licensing.CanMemberActivate(2, 3) || licensing.CanMemberActivate(3, 3) {
		t.Fatal("member device limit check mismatch")
	}

	// Trial calculations
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	policy := licensing.TrialPolicy{TrialDays: 14, OfflineGraceDays: 7, RevalidationDays: 3}
	start, end := licensing.StartTrial(policy, now)
	st := licensing.ComputeTrialStatus(policy, licensing.MachineTrialState{TrialStartedAt: &start, TrialEndsAt: &end}, now.Add(36*time.Hour))
	if !st.Active || st.Expired || st.DaysLeft != 13 {
		t.Fatalf("expected active trial with 13 ceiling days left, got %+v", st)
	}
	expiredSt := licensing.ComputeTrialStatus(policy, licensing.MachineTrialState{TrialStartedAt: &start, TrialEndsAt: &end}, now.Add(15*24*time.Hour))
	if expiredSt.Active || !expiredSt.Expired || expiredSt.DaysLeft != 0 {
		t.Fatalf("expected expired trial, got %+v", expiredSt)
	}
	if got := licensing.TrialEndingTargetDate(now, 3); got != "2026-12-10" {
		t.Fatalf("TrialEndingTargetDate = %q", got)
	}
	if got := licensing.TrialWinbackTargetDates(now, 2); strings.Join(got, ",") != "2026-12-07,2026-12-08,2026-12-09" {
		t.Fatalf("TrialWinbackTargetDates = %v", got)
	}
	if got := licensing.CleanMachineLabel("Kitze-MBP.local"); got != "Kitze-MBP" {
		t.Fatalf("CleanMachineLabel = %q", got)
	}
	if got := licensing.CleanMachineLabel("localhost"); got != "" {
		t.Fatalf("localhost should clean to empty, got %q", got)
	}
	sig := licensing.SignPlanMetadata("u1", "indie", "yearly", "sec")
	if !licensing.VerifyPlanSignature("u1", "indie", "yearly", sig, "sec") || licensing.VerifyPlanSignature("u2", "indie", "yearly", sig, "sec") {
		t.Fatal("plan signature verification mismatch")
	}
}

func TestMagicTokensResumeTokensAndOTPPortalBruteForce(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	// HMAC magic-link token
	tok, err := licensing.CreateMagicToken(licensing.TokenPayload{
		Purpose: "login",
		AppID:   "app_1",
		Email:   "buyer@example.com",
		Nonce:   "n_1",
	}, 30*time.Minute, "magic-secret", now)
	if err != nil {
		t.Fatalf("CreateMagicToken: %v", err)
	}
	p, ok := licensing.VerifyMagicToken(tok, "login", "magic-secret", now.Add(5*time.Minute))
	if !ok || p.Email != "buyer@example.com" || p.Nonce != "n_1" {
		t.Fatalf("VerifyMagicToken failed: p=%+v ok=%v", p, ok)
	}
	if _, ok := licensing.VerifyMagicToken(tok, "download", "magic-secret", now); ok {
		t.Fatal("wrong purpose must fail")
	}
	if _, ok := licensing.VerifyMagicToken(tok, "login", "magic-secret", now.Add(31*time.Minute)); ok {
		t.Fatal("expired magic token must fail")
	}

	// Domain-separated resume token
	rt := licensing.SignResumeToken("resume-sec", "polar-resume", "sub_99", 10*24*time.Hour, now)
	if subID, ok := licensing.VerifyResumeToken("resume-sec", "polar-resume", rt, now.Add(time.Hour)); !ok || subID != "sub_99" {
		t.Fatalf("VerifyResumeToken failed: subID=%q ok=%v", subID, ok)
	}
	if _, ok := licensing.VerifyResumeToken("resume-sec", "wrong-domain", rt, now); ok {
		t.Fatal("wrong domain must fail resume token verification")
	}

	// Brute-force-guarded OTP customer portal
	cur := now
	portal := licensing.NewPortalManager(licensing.PortalConfig{
		MaxFailedAttempts: 3,
		LockWindow:        15 * time.Minute,
		RequestLimit:      2,
		RequestWindow:     15 * time.Minute,
		Now:               func() time.Time { return cur },
	})

	code, _, err := portal.RequestCode(context.Background(), "app_1", "Alice@Example.com")
	if err != nil || !licensing.IsWellFormedOTP(code) {
		t.Fatalf("RequestCode failed: code=%q err=%v", code, err)
	}

	// 2 bad guesses -> ErrInvalidOTP; 3rd bad guess -> ErrPortalLockedOut + pending OTP purged!
	for i := range 2 {
		if _, err := portal.VerifyCode(context.Background(), "app_1", "alice@example.com", "000000"); !errors.Is(err, licensing.ErrInvalidOTP) {
			t.Fatalf("bad guess %d expected ErrInvalidOTP, got %v", i+1, err)
		}
	}
	if _, err := portal.VerifyCode(context.Background(), "app_1", "alice@example.com", "000000"); !errors.Is(err, licensing.ErrPortalLockedOut) {
		t.Fatalf("3rd bad guess expected ErrPortalLockedOut, got %v", err)
	}

	// Even after lock window expires, the purged OTP cannot be redeemed!
	cur = cur.Add(16 * time.Minute)
	if _, err := portal.VerifyCode(context.Background(), "app_1", "alice@example.com", code); !errors.Is(err, licensing.ErrInvalidOTP) {
		t.Fatalf("purged OTP should fail after unlock, got %v", err)
	}

	// Issue fresh OTP and verify -> returns raw session token stored hashed.
	code2, _, err := portal.RequestCode(context.Background(), "app_1", "alice@example.com")
	if err != nil {
		t.Fatalf("second RequestCode failed: %v", err)
	}
	sessTok, err := portal.VerifyCode(context.Background(), "app_1", "alice@example.com", code2)
	if err != nil || len(sessTok) != 64 {
		t.Fatalf("VerifyCode failed: tok=%q err=%v", sessTok, err)
	}
	// Replay of burned OTP must fail.
	if _, err := portal.VerifyCode(context.Background(), "app_1", "alice@example.com", code2); !errors.Is(err, licensing.ErrInvalidOTP) {
		t.Fatalf("reused OTP must fail, got %v", err)
	}
	// ValidateSession resolves email and RevokeSession logs out.
	email, ok, err := portal.ValidateSession(context.Background(), "app_1", sessTok)
	if err != nil || !ok || email != "alice@example.com" {
		t.Fatalf("ValidateSession failed: email=%q ok=%v err=%v", email, ok, err)
	}
	_ = portal.RevokeSession(context.Background(), "app_1", sessTok)
	if _, ok, _ := portal.ValidateSession(context.Background(), "app_1", sessTok); ok {
		t.Fatal("revoked session should not validate")
	}
}

func TestDesktopBillingStateAndPrivacyScrubber(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pausedAt := "2026-12-01"
	pausedFrom := "2026-12-15"
	cat := licensing.StaticPlanCatalog{AnnualPlanIDs: []int{20}, LifetimePlanIDs: []int{99}}

	sub := &licensing.BillingSubscription{
		ID:              "sub_1",
		BillingProvider: "Paddle",
		PlanID:          20,
		Status:          "paused",
		PausedAt:        &pausedAt,
		PausedFrom:      &pausedFrom,
		UserID:          "usr_owner",
		ProviderEvents: []json.RawMessage{
			json.RawMessage(`{"alert_name":"subscription_updated","paused_at":"2026-12-01","paused_reason":"delinquent"}`),
		},
	}

	st := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		Membership: &licensing.BillingMembership{Subscription: sub},
		UserID:     "usr_owner",
	}, licensing.BillingStateOptions{Plans: cat}, now)

	if st.State != "paused" || st.Plan != "annual" || !st.IsOwner || st.PausedReason == nil || *st.PausedReason != "delinquent" {
		t.Fatalf("unexpected DesktopBillingState: %+v", st)
	}
	if !licensing.NeedsPaymentUpdate(st) {
		t.Fatal("delinquent paused owner subscription must need payment update")
	}

	// Standalone trial state
	trialSt := licensing.ComputeDesktopBillingState(&licensing.BillingActivation{
		Trial:  &licensing.BillingTrial{CreatedAt: now.AddDate(0, 0, -4)},
		UserID: "usr_trial",
	}, licensing.BillingStateOptions{TrialLengthDays: 14}, now)
	if trialSt.State != "trialing" || trialSt.TrialDay == nil || *trialSt.TrialDay != 4 || trialSt.TrialEndsAt == nil || *trialSt.TrialEndsAt != "2026-12-17" {
		t.Fatalf("unexpected trial billing state: %+v", trialSt)
	}

	// Privacy config scrubber
	rawCfg := map[string]any{
		"theme":     "dark",
		"apiKey":    "sk_live_secret",
		"downloads": []any{"file1"},
		"note":      "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig sent to alice@example.com from /Users/alice/work and C:\\Users\\Alice\\Docs",
		"nested":    map[string]any{"userPassword": "123", "ok": true},
	}
	scrubbed := licensing.ScrubConfigSnapshot(rawCfg).(map[string]any)
	if _, has := scrubbed["apiKey"]; has {
		t.Fatal("apiKey must be stripped")
	}
	if _, has := scrubbed["downloads"]; has {
		t.Fatal("exact sensitive key 'downloads' must be stripped")
	}
	note := scrubbed["note"].(string)
	for _, leak := range []string{"eyJhbGci", "alice@example.com", "/Users/alice", `C:\Users\Alice`} {
		if strings.Contains(note, leak) {
			t.Fatalf("scrubbed note leaked %q: %q", leak, note)
		}
	}
	if _, has := scrubbed["nested"].(map[string]any)["userPassword"]; has {
		t.Fatal("nested userPassword must be stripped")
	}

	// Keyed IP hasher (normalizes ::ffff: and is idempotent)
	hasher := licensing.IPHasher{Secret: licensing.DeriveIPHashSecret("app-secret", "")}
	h1 := hasher.Hash("::ffff:203.0.113.7")
	h2 := hasher.Hash("203.0.113.7")
	if h1 != h2 || !strings.HasPrefix(h1, "hmac:") || len(h1) != len("hmac:")+32 {
		t.Fatalf("IPHasher mismatch: h1=%q h2=%q", h1, h2)
	}
	if hasher.Hash(h1) != h1 {
		t.Fatal("IPHasher must be idempotent on already-hashed values")
	}
}

func TestLaravelPackageIntegration(t *testing.T) {
	t.Parallel()

	store := licensing.NewMemoryInternalStore()
	store.PutLicense(licensing.InternalLicense{
		AppID:                 "app_lar",
		Key:                   "WXYZ-1234-ABCD-5678",
		Status:                licensing.StatusActive,
		MaxActivations:        3,
		AllowUserDeactivation: true,
	})

	env := config.NewEnv(map[string]string{
		"APP_ENV":              "testing",
		"APP_KEY":              "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":       "memory",
		"CACHE_STORE":          "memory",
		"LICENSE_TOKEN_SECRET": "lar-secret",
	})

	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			licensing.New(func(cfg *licensing.Config) {
				cfg.InternalStore = store
			}),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/activate", func(r *web.Request) *web.Response {
					eng := licensing.EngineFrom(r)
					portal := licensing.PortalFrom(r)
					pkg := licensing.From(r)
					if eng == nil || portal == nil || pkg == nil {
						return web.Abort(http.StatusInternalServerError)
					}
					res, err := eng.Activate(r, licensing.ProviderInternal, licensing.ActivateRequest{
						AppID:      "app_lar",
						LicenseKey: "WXYZ-1234-ABCD-5678",
						DeviceID:   "dev_lar",
					})
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(res)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://localhost/activate", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"valid":true`) {
		t.Fatalf("unexpected Laravel activate response: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPolarProviderAPIVersionOverride(t *testing.T) {
	t.Parallel()

	if licensing.DefaultPolarAPIVersion != "2026-10" {
		t.Fatalf("DefaultPolarAPIVersion = %q, want %q", licensing.DefaultPolarAPIVersion, "2026-10")
	}

	var mu sync.Mutex
	seen := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = append(seen[r.URL.Path], r.Header.Get("Polar-Version"))
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/customer-portal/license-keys/activate":
			_, _ = w.Write([]byte(`{"id":"pact_2","license_key":{"benefit_id":"ben_ok","status":"granted","limit_activations":2}}`))
		case "/v1/customer-portal/license-keys/validate":
			_, _ = w.Write([]byte(`{"status":"granted","benefit_id":"ben_ok","limit_activations":2}`))
		case "/v1/customer-portal/license-keys/deactivate":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/products":
			_, _ = w.Write([]byte(`{"items":[{"id":"prod_ok"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Custom APIVersion override is sent on activate, validate, deactivate, and checkBenefitAllowed (/v1/products).
	custom := licensing.NewPolarProvider(licensing.PolarProviderConfig{
		BaseURL:           srv.URL,
		APIVersion:        " 2027-01 ",
		AccessToken:       "polar_tok",
		OrganizationID:    "org_1",
		AllowedProductIDs: []string{"prod_ok"},
		HTTPClient:        srv.Client(),
	})
	if res, err := custom.Activate(context.Background(), licensing.ActivateRequest{LicenseKey: "K1", DeviceName: "Mac"}); err != nil || !res.Valid {
		t.Fatalf("custom Activate = (%+v, %v)", res, err)
	}
	if res, err := custom.Validate(context.Background(), licensing.ValidateRequest{LicenseKey: "K1", ActivationID: "pact_2"}); err != nil || !res.Valid {
		t.Fatalf("custom Validate = (%+v, %v)", res, err)
	}
	if res, err := custom.Deactivate(context.Background(), licensing.DeactivateRequest{LicenseKey: "K1", ActivationID: "pact_2"}); err != nil || !res.Valid {
		t.Fatalf("custom Deactivate = (%+v, %v)", res, err)
	}

	mu.Lock()
	for _, path := range []string{
		"/v1/customer-portal/license-keys/activate",
		"/v1/customer-portal/license-keys/validate",
		"/v1/customer-portal/license-keys/deactivate",
		"/v1/products",
	} {
		got := seen[path]
		if len(got) == 0 {
			mu.Unlock()
			t.Fatalf("custom: expected request to %s", path)
		}
		for _, v := range got {
			if v != "2027-01" {
				mu.Unlock()
				t.Fatalf("custom %s Polar-Version = %q, want %q", path, v, "2027-01")
			}
		}
	}
	seen = map[string][]string{}
	mu.Unlock()

	// 2. Whitespace-only APIVersion falls back to DefaultPolarAPIVersion ("2026-10").
	fallback := licensing.NewPolarProvider(licensing.PolarProviderConfig{
		BaseURL:           srv.URL,
		APIVersion:        "   ",
		AccessToken:       "polar_tok",
		OrganizationID:    "org_1",
		AllowedProductIDs: []string{"prod_ok"},
		HTTPClient:        srv.Client(),
	})
	if res, err := fallback.Validate(context.Background(), licensing.ValidateRequest{LicenseKey: "K1"}); err != nil || !res.Valid {
		t.Fatalf("fallback Validate = (%+v, %v)", res, err)
	}
	mu.Lock()
	for _, path := range []string{"/v1/customer-portal/license-keys/validate", "/v1/products"} {
		if got := seen[path]; len(got) != 1 || got[0] != "2026-10" {
			mu.Unlock()
			t.Fatalf("fallback %s Polar-Version = %v, want [2026-10]", path, got)
		}
	}
	mu.Unlock()

	// 3. Package.Register reads POLAR_API_VERSION from env and defaults to DefaultPolarAPIVersion.
	for _, tc := range []struct {
		name string
		val  string
		want string
	}{
		{name: "default", val: "", want: "2026-10"},
		{name: "override", val: "2027-01", want: "2027-01"},
	} {
		envMap := map[string]string{
			"APP_ENV":               "testing",
			"APP_KEY":               "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"SESSION_DRIVER":        "memory",
			"CACHE_STORE":           "memory",
			"POLAR_ORGANIZATION_ID": "org_1",
		}
		if tc.val != "" {
			envMap["POLAR_API_VERSION"] = tc.val
		}
		env := config.NewEnv(envMap)
		pkg := licensing.New()
		app, err := laravel.New(laravel.Options{
			Env:      env,
			Config:   config.FromEnv(env),
			Packages: []laravel.Package{pkg},
		})
		if err != nil {
			t.Fatalf("%s laravel.New: %v", tc.name, err)
		}
		if pkg.Config().Polar == nil || pkg.Config().Polar.APIVersion != tc.want {
			app.Close()
			t.Fatalf("%s Polar.APIVersion = %+v, want %q", tc.name, pkg.Config().Polar, tc.want)
		}
		app.Close()
	}
}
