package licensing_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	licensing "github.com/kitze/laravel-go-licensing"
)

// astra63FindLicense retrieves a license and fails the test if it is missing.
func astra63FindLicense(
	t *testing.T,
	store *licensing.MemoryInternalStore,
	appID, key string,
) *licensing.InternalLicense {
	t.Helper()

	lic, err := store.FindLicense(context.Background(), appID, key)
	if err != nil {
		t.Fatalf("FindLicense(%q, %q): %v", appID, key, err)
	}
	if lic == nil {
		t.Fatalf("FindLicense(%q, %q): license not found", appID, key)
	}

	return lic
}

// astra63ListActive retrieves all active devices for a license.
func astra63ListActive(
	t *testing.T,
	store *licensing.MemoryInternalStore,
	licenseID string,
) []licensing.InternalActivation {
	t.Helper()

	active, err := store.ListActiveActivations(
		context.Background(),
		licenseID,
	)
	if err != nil {
		t.Fatalf("ListActiveActivations(%q): %v", licenseID, err)
	}

	return active
}

// LGLIC-01: updating an existing normalized key must never change its ID,
// even when the incoming license omits the ID or supplies a different one.
func TestAstra63PutLicensePreservesIDAndActivations(t *testing.T) {
	tests := []struct {
		name      string
		initialID string
		updateID  string
	}{
		{
			name:      "generated ID and omitted update ID",
			initialID: "",
			updateID:  "",
		},
		{
			name:      "generated ID and conflicting update ID",
			initialID: "",
			updateID:  "replacement-id",
		},
		{
			name:      "explicit ID and omitted update ID",
			initialID: "original-id",
			updateID:  "",
		},
		{
			name:      "explicit ID and conflicting update ID",
			initialID: "original-id",
			updateID:  "replacement-id",
		},
		{
			name:      "explicit ID and identical update ID",
			initialID: "original-id",
			updateID:  "original-id",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := licensing.NewMemoryInternalStore()
			provider := licensing.NewInternalProvider(store)

			const (
				appID    = "astra63-app"
				key      = "ABCD-EFGH-IJKL-MNOP"
				deviceID = "device-A"
			)

			store.PutLicense(licensing.InternalLicense{
				ID:             tc.initialID,
				AppID:          appID,
				Key:            key,
				CustomerEmail:  "before@example.com",
				MaxActivations: 3,
			})

			before := astra63FindLicense(t, store, appID, key)
			if before.ID == "" {
				t.Fatal("initial license has an empty ID")
			}
			if tc.initialID != "" && before.ID != tc.initialID {
				t.Fatalf("initial ID = %q, want %q", before.ID, tc.initialID)
			}

			activated, err := provider.Activate(ctx, licensing.ActivateRequest{
				AppID:      appID,
				LicenseKey: key,
				DeviceID:   deviceID,
			})
			if err != nil {
				t.Fatalf("Activate: %v", err)
			}
			if !activated.Valid || activated.ActivationID == "" {
				t.Fatalf("initial activation failed: %+v", activated)
			}

			// The padded key must address the same normalized entry.
			store.PutLicense(licensing.InternalLicense{
				ID:             tc.updateID,
				AppID:          appID,
				Key:            " \t" + key + "\n ",
				CustomerEmail:  "after@example.com",
				MaxActivations: 5,
			})

			after := astra63FindLicense(t, store, appID, key)

			if after.ID != before.ID {
				t.Fatalf(
					"license ID changed on update: before=%q after=%q",
					before.ID,
					after.ID,
				)
			}
			if after.Key != licensing.NormalizeLicenseKey(key) {
				t.Errorf("stored key is not normalized: %q", after.Key)
			}
			if after.CustomerEmail != "after@example.com" {
				t.Errorf("customer email was not updated: %q", after.CustomerEmail)
			}
			if after.MaxActivations != 5 {
				t.Errorf("MaxActivations = %d, want 5", after.MaxActivations)
			}

			active := astra63ListActive(t, store, after.ID)
			if len(active) != 1 {
				t.Fatalf("active count after update = %d, want 1", len(active))
			}
			if active[0].ID != activated.ActivationID {
				t.Errorf(
					"activation ID changed: got %q, want %q",
					active[0].ID,
					activated.ActivationID,
				)
			}
			if active[0].LicenseID != before.ID {
				t.Errorf(
					"activation license ID = %q, want %q",
					active[0].LicenseID,
					before.ID,
				)
			}

			validated, err := provider.Validate(ctx, licensing.ValidateRequest{
				AppID:        appID,
				LicenseKey:   key,
				ActivationID: activated.ActivationID,
				DeviceID:     deviceID,
			})
			if err != nil {
				t.Fatalf("Validate after update: %v", err)
			}
			if !validated.Valid {
				t.Fatalf("existing activation was orphaned: %+v", validated)
			}
			if validated.ActivationID != activated.ActivationID {
				t.Errorf(
					"validated activation ID = %q, want %q",
					validated.ActivationID,
					activated.ActivationID,
				)
			}
		})
	}
}

// LGLIC-01: generated IDs must skip all explicitly occupied lic_N IDs.
func TestAstra63PutLicenseSkipsExplicitGeneratedIDs(t *testing.T) {
	store := licensing.NewMemoryInternalStore()

	const appID = "astra63-app"

	// Do not activate anything before generating the next license ID:
	// activations and licenses share the same nextID counter.
	store.PutLicense(licensing.InternalLicense{
		ID:    "lic_1",
		AppID: appID,
		Key:   "AAAA-BBBB-CCCC-DDDD",
	})
	store.PutLicense(licensing.InternalLicense{
		ID:    "lic_2",
		AppID: appID,
		Key:   "EEEE-FFFF-GGGG-HHHH",
	})
	store.PutLicense(licensing.InternalLicense{
		AppID: appID,
		Key:   "IIII-JJJJ-KKKK-LLLL",
	})
	store.PutLicense(licensing.InternalLicense{
		AppID: appID,
		Key:   "MMMM-NNNN-OOOO-PPPP",
	})

	tests := []struct {
		key    string
		wantID string
	}{
		{"AAAA-BBBB-CCCC-DDDD", "lic_1"},
		{"EEEE-FFFF-GGGG-HHHH", "lic_2"},
		{"IIII-JJJJ-KKKK-LLLL", "lic_3"},
		{"MMMM-NNNN-OOOO-PPPP", "lic_4"},
	}

	seen := make(map[string]string)

	for _, tc := range tests {
		lic := astra63FindLicense(t, store, appID, tc.key)

		if lic.ID != tc.wantID {
			t.Errorf("key %q: ID = %q, want %q", tc.key, lic.ID, tc.wantID)
		}
		if previousKey, exists := seen[lic.ID]; exists {
			t.Fatalf(
				"license ID collision: keys %q and %q share %q",
				previousKey,
				tc.key,
				lic.ID,
			)
		}
		seen[lic.ID] = tc.key
	}
}

// LGLIC-01: duplicate explicit IDs must not cause licenses to share
// activation slices, including across different applications.
func TestAstra63PutLicenseDuplicateExplicitIDIsolation(t *testing.T) {
	tests := []struct {
		name      string
		secondApp string
		secondKey string
	}{
		{
			name:      "different keys in same application",
			secondApp: "app-A",
			secondKey: "EEEE-FFFF-GGGG-HHHH",
		},
		{
			name:      "same key in different applications",
			secondApp: "app-B",
			secondKey: "AAAA-BBBB-CCCC-DDDD",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := licensing.NewMemoryInternalStore()
			provider := licensing.NewInternalProvider(store)

			const (
				firstApp = "app-A"
				firstKey = "AAAA-BBBB-CCCC-DDDD"
				sharedID = "shared-explicit-id"
				deviceID = "same-device"
			)

			store.PutLicense(licensing.InternalLicense{
				ID:             sharedID,
				AppID:          firstApp,
				Key:            firstKey,
				MaxActivations: 1,
			})

			firstResult, err := provider.Activate(ctx, licensing.ActivateRequest{
				AppID:      firstApp,
				LicenseKey: firstKey,
				DeviceID:   deviceID,
			})
			if err != nil || !firstResult.Valid {
				t.Fatalf("first Activate: result=%+v err=%v", firstResult, err)
			}

			store.PutLicense(licensing.InternalLicense{
				ID:             sharedID,
				AppID:          tc.secondApp,
				Key:            tc.secondKey,
				MaxActivations: 1,
			})

			first := astra63FindLicense(t, store, firstApp, firstKey)
			second := astra63FindLicense(t, store, tc.secondApp, tc.secondKey)

			if first.ID != sharedID {
				t.Fatalf("original ID = %q, want %q", first.ID, sharedID)
			}
			if second.ID == "" || second.ID == first.ID {
				t.Fatalf(
					"duplicate explicit ID was not resolved: first=%q second=%q",
					first.ID,
					second.ID,
				)
			}

			if active := astra63ListActive(t, store, second.ID); len(active) != 0 {
				t.Fatalf("second license inherited %d activations", len(active))
			}

			// An activation belonging to the first license must not
			// validate against the second license.
			cross, err := provider.Validate(ctx, licensing.ValidateRequest{
				AppID:        tc.secondApp,
				LicenseKey:   tc.secondKey,
				ActivationID: firstResult.ActivationID,
				DeviceID:     deviceID,
			})
			if err != nil {
				t.Fatalf("cross-license Validate: %v", err)
			}
			if cross.Valid || cross.ErrorCode != licensing.CodeNotActivated {
				t.Fatalf("cross-license activation was accepted: %+v", cross)
			}

			secondResult, err := provider.Activate(ctx, licensing.ActivateRequest{
				AppID:      tc.secondApp,
				LicenseKey: tc.secondKey,
				DeviceID:   deviceID,
			})
			if err != nil || !secondResult.Valid {
				t.Fatalf("second Activate: result=%+v err=%v", secondResult, err)
			}
			if secondResult.ActivationID == "" ||
				secondResult.ActivationID == firstResult.ActivationID {
				t.Fatalf(
					"licenses share an activation ID: first=%q second=%q",
					firstResult.ActivationID,
					secondResult.ActivationID,
				)
			}

			for _, lic := range []*licensing.InternalLicense{first, second} {
				active := astra63ListActive(t, store, lic.ID)
				if len(active) != 1 {
					t.Fatalf(
						"license %q has %d activations, want 1",
						lic.ID,
						len(active),
					)
				}
				if active[0].LicenseID != lic.ID {
					t.Errorf(
						"activation belongs to %q, want %q",
						active[0].LicenseID,
						lic.ID,
					)
				}
			}

			// A replacement ID allocated after a collision must itself
			// be present in the reverse index.
			store.PutLicense(licensing.InternalLicense{
				ID:    second.ID,
				AppID: "app-C",
				Key:   "IIII-JJJJ-KKKK-LLLL",
			})

			third := astra63FindLicense(t, store, "app-C", "IIII-JJJJ-KKKK-LLLL")
			if third.ID == "" || third.ID == first.ID || third.ID == second.ID {
				t.Fatalf(
					"replacement ID was not indexed: first=%q second=%q third=%q",
					first.ID,
					second.ID,
					third.ID,
				)
			}

			// An update must not steal another existing license's ID.
			store.PutLicense(licensing.InternalLicense{
				ID:    first.ID,
				AppID: tc.secondApp,
				Key:   tc.secondKey,
			})

			updated := astra63FindLicense(t, store, tc.secondApp, tc.secondKey)
			if updated.ID != second.ID {
				t.Fatalf(
					"update stole an existing license ID: got %q, want %q",
					updated.ID,
					second.ID,
				)
			}

			active := astra63ListActive(t, store, updated.ID)
			if len(active) != 1 || active[0].ID != secondResult.ActivationID {
				t.Fatalf("second license lost its original activation: %+v", active)
			}
		})
	}
}

// LGLIC-01: lazy initialization must work without the constructor, and
// existing default status and activation-limit behavior must be retained.
func TestAstra63PutLicenseZeroValueAndDefaults(t *testing.T) {
	var store licensing.MemoryInternalStore

	const (
		appID = "astra63-app"
		key   = "AAAA-BBBB-CCCC-DDDD"
	)

	store.PutLicense(licensing.InternalLicense{
		ID:    "lic_1",
		AppID: appID,
		Key:   key,
	})
	store.PutLicense(licensing.InternalLicense{
		AppID: appID,
		Key:   "EEEE-FFFF-GGGG-HHHH",
	})

	first := astra63FindLicense(t, &store, appID, key)
	second := astra63FindLicense(t, &store, appID, "EEEE-FFFF-GGGG-HHHH")

	if first.ID != "lic_1" || second.ID != "lic_2" {
		t.Fatalf("unexpected IDs: first=%q second=%q", first.ID, second.ID)
	}
	if first.Status != licensing.StatusActive {
		t.Errorf("default status = %q, want %q", first.Status, licensing.StatusActive)
	}
	if first.MaxActivations != licensing.DefaultMaxActivationsPerUser {
		t.Errorf(
			"default MaxActivations = %d, want %d",
			first.MaxActivations,
			licensing.DefaultMaxActivationsPerUser,
		)
	}
	if first.ExpiresAt != nil {
		t.Errorf("nil ExpiresAt unexpectedly changed to %v", first.ExpiresAt)
	}

	provider := licensing.NewInternalProvider(&store)
	result, err := provider.Activate(context.Background(), licensing.ActivateRequest{
		AppID:      appID,
		LicenseKey: key,
		DeviceID:   "device-A",
	})
	if err != nil || !result.Valid {
		t.Fatalf("zero-value store activation: result=%+v err=%v", result, err)
	}
}

// LGLIC-03: both the write and read boundaries must defensively copy
// ExpiresAt. Pointer identity and value isolation are checked separately.
func TestAstra63LicenseExpiryDefensiveCopies(t *testing.T) {
	store := licensing.NewMemoryInternalStore()

	const (
		appID = "astra63-app"
		key   = "AAAA-BBBB-CCCC-DDDD"
	)

	want := time.Date(2040, time.January, 2, 3, 4, 5, 0, time.UTC)
	input := want

	store.PutLicense(licensing.InternalLicense{
		AppID:     appID,
		Key:       key,
		ExpiresAt: &input,
	})

	// Mutating the caller-owned input must not affect stored data.
	input = want.Add(24 * time.Hour)

	first := astra63FindLicense(t, store, appID, key)
	if first.ExpiresAt == nil {
		t.Fatal("first lookup returned nil ExpiresAt")
	}
	if first.ExpiresAt == &input {
		t.Error("FindLicense returned the caller's original timestamp pointer")
	}
	if !first.ExpiresAt.Equal(want) {
		t.Fatalf(
			"PutLicense retained caller-owned timestamp: got %v, want %v",
			*first.ExpiresAt,
			want,
		)
	}

	second := astra63FindLicense(t, store, appID, key)
	if second.ExpiresAt == nil {
		t.Fatal("second lookup returned nil ExpiresAt")
	}
	if first.ExpiresAt == second.ExpiresAt {
		t.Error("independent FindLicense calls shared an ExpiresAt pointer")
	}

	// Mutating one returned snapshot must not affect another snapshot
	// or a subsequent lookup.
	*first.ExpiresAt = want.Add(-24 * time.Hour)

	if !second.ExpiresAt.Equal(want) {
		t.Fatalf("first snapshot mutation affected second snapshot: %v", *second.ExpiresAt)
	}

	third := astra63FindLicense(t, store, appID, key)
	if third.ExpiresAt == nil || !third.ExpiresAt.Equal(want) {
		t.Fatalf("returned timestamp mutation affected stored expiry: %v", third.ExpiresAt)
	}

	// Updates must also clone incoming timestamps.
	updatedWant := want.AddDate(1, 0, 0)
	updatedInput := updatedWant

	store.PutLicense(licensing.InternalLicense{
		AppID:     appID,
		Key:       key,
		ExpiresAt: &updatedInput,
	})

	updatedInput = updatedWant.Add(48 * time.Hour)

	updated := astra63FindLicense(t, store, appID, key)
	if updated.ExpiresAt == nil || !updated.ExpiresAt.Equal(updatedWant) {
		t.Fatalf("updated expiry was not cloned: got %v, want %v", updated.ExpiresAt, updatedWant)
	}

	// Nil expiry must remain supported, including when clearing a
	// previously non-nil expiry.
	store.PutLicense(licensing.InternalLicense{
		AppID:     appID,
		Key:       key,
		ExpiresAt: nil,
	})

	cleared := astra63FindLicense(t, store, appID, key)
	if cleared.ExpiresAt != nil {
		t.Errorf("cleared ExpiresAt = %v, want nil", cleared.ExpiresAt)
	}
}

// LGLIC-03: run with go test -race. A caller-owned input timestamp and a
// previously returned timestamp may be mutated concurrently with store reads
// because neither should alias the store's internal timestamp.
func TestAstra63LicenseExpiryConcurrentIsolation(t *testing.T) {
	tests := []struct {
		name        string
		mutateInput bool
	}{
		{
			name:        "caller-owned input",
			mutateInput: true,
		},
		{
			name:        "returned snapshot",
			mutateInput: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := licensing.NewMemoryInternalStore()

			const (
				appID      = "astra63-app"
				key        = "AAAA-BBBB-CCCC-DDDD"
				iterations = 2000
			)

			want := time.Date(2040, time.January, 2, 3, 4, 5, 0, time.UTC)
			input := want

			store.PutLicense(licensing.InternalLicense{
				AppID:     appID,
				Key:       key,
				ExpiresAt: &input,
			})

			snapshot := astra63FindLicense(t, store, appID, key)
			if snapshot.ExpiresAt == nil {
				t.Fatal("missing initial ExpiresAt")
			}

			target := snapshot.ExpiresAt
			if tc.mutateInput {
				target = &input
			}

			start := make(chan struct{})
			errs := make(chan error, 1)
			var wg sync.WaitGroup

			wg.Add(2)

			go func() {
				defer wg.Done()
				<-start

				for i := 1; i <= iterations; i++ {
					*target = want.Add(time.Duration(i) * time.Second)
				}
			}()

			go func() {
				defer wg.Done()
				<-start

				for i := 0; i < iterations; i++ {
					lic, err := store.FindLicense(ctx, appID, key)
					if err != nil {
						errs <- fmt.Errorf("FindLicense: %w", err)
						return
					}
					if lic == nil || lic.ExpiresAt == nil {
						errs <- fmt.Errorf("missing license or expiry at iteration %d", i)
						return
					}
					if !lic.ExpiresAt.Equal(want) {
						errs <- fmt.Errorf(
							"stored expiry changed at iteration %d",
							i,
						)
						return
					}
				}
			}()

			close(start)
			wg.Wait()
			close(errs)

			for err := range errs {
				t.Error(err)
			}

			final := astra63FindLicense(t, store, appID, key)
			if final.ExpiresAt == nil || !final.ExpiresAt.Equal(want) {
				t.Errorf(
					"final stored expiry = %v, want %v",
					final.ExpiresAt,
					want,
				)
			}
		})
	}
}

// LGLIC-06: exercise the unexported runningSubscriptionState through the
// public StateForSubscription API for both supported providers.
func TestAstra63RunningSubscriptionState(t *testing.T) {
	tests := []struct {
		name   string
		status string
		want   string
	}{
		{"active", "active", "active"},
		{"uppercase active", "ACTIVE", "active"},
		{"mixed active", "AcTiVe", "active"},
		{"padded active", " \tACTIVE\n ", "active"},

		{"past due", "past_due", "past_due"},
		{"uppercase past due", "PAST_DUE", "past_due"},
		{"mixed past due", "PaSt_DuE", "past_due"},
		{"padded past due", "\t PaSt_DuE \n", "past_due"},

		{"trialing", "trialing", "trialing"},
		{"uppercase trialing", "TRIALING", "trialing"},
		{"mixed trialing", "TrIaLiNg", "trialing"},
		{"padded trialing", " \nTRIALING\t ", "trialing"},

		{"empty", "", "unknown"},
		{"spaces only", "     ", "unknown"},
		{"whitespace only", " \t\r\n ", "unknown"},
		{"unknown literal", "unknown", "unknown"},
		{"unrecognized", "unexpected_status", "unknown"},
		{"padded unrecognized", "  UNRECOGNIZED  ", "unknown"},
		{"inactive", "inactive", "unknown"},
		{"expired", "expired", "unknown"},
		{"suspended", "suspended", "unknown"},
		{"incomplete", "incomplete", "unknown"},
		{"invalid past due spelling", "past due", "unknown"},
	}

	for _, provider := range []string{"Polar", "Paddle"} {
		t.Run(provider, func(t *testing.T) {
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					sub := &licensing.BillingSubscription{
						BillingProvider: provider,
						Status:          tc.status,
					}

					got := licensing.StateForSubscription(sub)

					if got.State != tc.want {
						t.Errorf(
							"provider=%q status=%q: State = %q, want %q",
							provider,
							tc.status,
							got.State,
							tc.want,
						)
					}

					// Normalization must not mutate the caller's object.
					if sub.Status != tc.status {
						t.Errorf(
							"input status mutated: got %q, want %q",
							sub.Status,
							tc.status,
						)
					}
				})
			}
		})
	}
}

// LGLIC-06: provider-specific non-running status comparisons must also
// be trimmed and case-insensitive.
func TestAstra63SubscriptionSpecialStatusNormalization(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		status   string
		want     string
	}{
		{
			name:     "Polar canceled",
			provider: "Polar",
			status:   "canceled",
			want:     "deleted",
		},
		{
			name:     "Polar padded uppercase canceled",
			provider: "Polar",
			status:   " \tCANCELED\n ",
			want:     "deleted",
		},
		{
			name:     "Polar mixed canceled",
			provider: "pOlAr",
			status:   " CaNcElEd ",
			want:     "deleted",
		},
		{
			name:     "Paddle deleted",
			provider: "Paddle",
			status:   "deleted",
			want:     "deleted",
		},
		{
			name:     "Paddle padded uppercase deleted",
			provider: "Paddle",
			status:   "\t DELETED \n",
			want:     "deleted",
		},
		{
			name:     "Paddle mixed deleted",
			provider: "Paddle",
			status:   " DeLeTeD ",
			want:     "deleted",
		},
		{
			name:     "Paddle paused",
			provider: "Paddle",
			status:   "paused",
			want:     "paused",
		},
		{
			name:     "Paddle padded uppercase paused",
			provider: "Paddle",
			status:   "\n PAUSED \t",
			want:     "paused",
		},
		{
			name:     "Paddle mixed paused",
			provider: "Paddle",
			status:   " PaUsEd ",
			want:     "paused",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sub := &licensing.BillingSubscription{
				BillingProvider: tc.provider,
				Status:          tc.status,
			}

			got := licensing.StateForSubscription(sub)

			if got.State != tc.want {
				t.Errorf(
					"provider=%q status=%q: State = %q, want %q",
					tc.provider,
					tc.status,
					got.State,
					tc.want,
				)
			}
		})
	}

	t.Run("nil subscription remains none", func(t *testing.T) {
		got := licensing.StateForSubscription(nil)
		if got.State != "none" {
			t.Errorf("StateForSubscription(nil).State = %q, want none", got.State)
		}
	})
}

// LGLIC-08: activation and validation must use consistent device ID
// trimming, both with and without an explicit activation ID.
func TestAstra63ValidateTrimmedDeviceID(t *testing.T) {
	ctx := context.Background()
	store := licensing.NewMemoryInternalStore()
	provider := licensing.NewInternalProvider(store)

	const (
		appID          = "astra63-app"
		key            = "AAAA-BBBB-CCCC-DDDD"
		deviceID       = "device-A"
		paddedDeviceID = " \tdevice-A\n "
	)

	store.PutLicense(licensing.InternalLicense{
		AppID:          appID,
		Key:            key,
		MaxActivations: 3,
	})

	activated, err := provider.Activate(ctx, licensing.ActivateRequest{
		AppID:      appID,
		LicenseKey: key,
		DeviceID:   paddedDeviceID,
	})
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if !activated.Valid || activated.ActivationID == "" {
		t.Fatalf("Activate failed: %+v", activated)
	}

	lic := astra63FindLicense(t, store, appID, key)
	active := astra63ListActive(t, store, lic.ID)

	if len(active) != 1 {
		t.Fatalf("active count = %d, want 1", len(active))
	}
	if active[0].DeviceID != deviceID {
		t.Fatalf("stored DeviceID = %q, want %q", active[0].DeviceID, deviceID)
	}

	tests := []struct {
		name             string
		deviceID         string
		withActivationID bool
	}{
		{
			name:     "same padded ID without activation ID",
			deviceID: paddedDeviceID,
		},
		{
			name:             "same padded ID with activation ID",
			deviceID:         paddedDeviceID,
			withActivationID: true,
		},
		{
			name:     "canonical ID without activation ID",
			deviceID: deviceID,
		},
		{
			name:             "canonical ID with activation ID",
			deviceID:         deviceID,
			withActivationID: true,
		},
		{
			name:     "different whitespace without activation ID",
			deviceID: "\r\n device-A \t",
		},
		{
			name:             "different whitespace with activation ID",
			deviceID:         "\r\n device-A \t",
			withActivationID: true,
		},
		{
			name:             "empty device ID with activation ID",
			deviceID:         "",
			withActivationID: true,
		},
		{
			name:             "whitespace-only device ID with activation ID",
			deviceID:         " \t\n ",
			withActivationID: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := licensing.ValidateRequest{
				AppID:      appID,
				LicenseKey: key,
				DeviceID:   tc.deviceID,
			}
			if tc.withActivationID {
				req.ActivationID = activated.ActivationID
			}

			got, err := provider.Validate(ctx, req)
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if !got.Valid {
				t.Fatalf("Validate rejected equivalent DeviceID: %+v", got)
			}
			if got.ActivationID != activated.ActivationID {
				t.Errorf(
					"ActivationID = %q, want %q",
					got.ActivationID,
					activated.ActivationID,
				)
			}
			if got.ActivationsUsed == nil || *got.ActivationsUsed != 1 {
				t.Errorf("expected exactly one activation: %+v", got)
			}
		})
	}

	t.Run("genuinely different device with activation ID", func(t *testing.T) {
		got, err := provider.Validate(ctx, licensing.ValidateRequest{
			AppID:        appID,
			LicenseKey:   key,
			ActivationID: activated.ActivationID,
			DeviceID:     " \tdevice-B\n ",
		})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if got.Valid || got.ErrorCode != licensing.CodeDeviceMismatch {
			t.Fatalf("expected CodeDeviceMismatch, got %+v", got)
		}
	})

	t.Run("unknown device without activation ID", func(t *testing.T) {
		got, err := provider.Validate(ctx, licensing.ValidateRequest{
			AppID:      appID,
			LicenseKey: key,
			DeviceID:   " device-B ",
		})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if got.Valid || got.ErrorCode != licensing.CodeNotActivated {
			t.Fatalf("expected CodeNotActivated, got %+v", got)
		}
	})

	t.Run("whitespace-only device without activation ID", func(t *testing.T) {
		got, err := provider.Validate(ctx, licensing.ValidateRequest{
			AppID:      appID,
			LicenseKey: key,
			DeviceID:   " \t\n ",
		})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if got.Valid || got.ErrorCode != licensing.CodeNotActivated {
			t.Fatalf("expected CodeNotActivated, got %+v", got)
		}
	})

	t.Run("device matching remains case-sensitive", func(t *testing.T) {
		got, err := provider.Validate(ctx, licensing.ValidateRequest{
			AppID:        appID,
			LicenseKey:   key,
			ActivationID: activated.ActivationID,
			DeviceID:     " DEVICE-A ",
		})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if got.Valid || got.ErrorCode != licensing.CodeDeviceMismatch {
			t.Fatalf("expected CodeDeviceMismatch, got %+v", got)
		}
	})
}

// LGLIC-12: idempotent activation must report the complete active count,
// not the number of active entries encountered before the matching device.
func TestAstra63ActivateDeviceIdempotentCount(t *testing.T) {
	ctx := context.Background()
	store := licensing.NewMemoryInternalStore()

	const (
		licenseID = "lic-astra63"
		max       = 3
	)

	now := time.Date(2030, time.January, 1, 12, 0, 0, 0, time.UTC)

	devices := []string{"A", "B", "C"}
	ids := make(map[string]string)
	createdAt := make(map[string]time.Time)

	for i, device := range devices {
		when := now.Add(time.Duration(i) * time.Minute)

		id, already, used, limit, err := store.ActivateDevice(
			ctx,
			licenseID,
			max,
			licensing.InternalActivation{
				DeviceID:   device,
				DeviceName: "Original " + device,
			},
			when,
		)
		if err != nil {
			t.Fatalf("initial activation of %s: %v", device, err)
		}
		if id == "" || already || limit || used != i+1 {
			t.Fatalf(
				"initial activation of %s: id=%q already=%v used=%d limit=%v",
				device,
				id,
				already,
				used,
				limit,
			)
		}

		ids[device] = id
		createdAt[device] = when
	}

	// A and B specifically catch the old premature-return defect.
	// All three devices must report the same complete count.
	for i, device := range devices {
		t.Run("reactivate "+device, func(t *testing.T) {
			when := now.Add(time.Hour + time.Duration(i)*time.Minute)

			id, already, used, limit, err := store.ActivateDevice(
				ctx,
				licenseID,
				max,
				licensing.InternalActivation{
					DeviceID:   device,
					DeviceName: "Updated " + device,
				},
				when,
			)
			if err != nil {
				t.Fatalf("ActivateDevice: %v", err)
			}
			if id != ids[device] {
				t.Errorf("activation ID = %q, want %q", id, ids[device])
			}
			if !already {
				t.Error("alreadyActive = false, want true")
			}
			if limit {
				t.Error("limitReached = true for an already active device")
			}
			if used != 3 {
				t.Errorf(
					"reactivating device %s: usedAfter = %d, want 3",
					device,
					used,
				)
			}

			active := astra63ListActive(t, store, licenseID)
			if len(active) != 3 {
				t.Fatalf("active count = %d, want 3", len(active))
			}

			found := false
			for _, act := range active {
				if act.DeviceID != device {
					continue
				}
				found = true

				if act.ID != ids[device] {
					t.Errorf("stored activation ID changed to %q", act.ID)
				}
				if act.DeviceName != "Updated "+device {
					t.Errorf("DeviceName was not refreshed: %q", act.DeviceName)
				}
				if !act.LastSeenAt.Equal(when) {
					t.Errorf("LastSeenAt = %v, want %v", act.LastSeenAt, when)
				}
				if !act.CreatedAt.Equal(createdAt[device]) {
					t.Errorf(
						"CreatedAt changed: got %v, want %v",
						act.CreatedAt,
						createdAt[device],
					)
				}
			}
			if !found {
				t.Fatalf("device %s disappeared after idempotent activation", device)
			}
		})
	}

	// The full license must continue rejecting a genuinely new device.
	id, already, used, limit, err := store.ActivateDevice(
		ctx,
		licenseID,
		max,
		licensing.InternalActivation{DeviceID: "D"},
		now.Add(2*time.Hour),
	)
	if err != nil {
		t.Fatalf("fourth activation: %v", err)
	}
	if id != "" || already || !limit || used != 3 {
		t.Fatalf(
			"fourth activation: id=%q already=%v used=%d limit=%v",
			id,
			already,
			used,
			limit,
		)
	}

	// Inactive records must not contribute to the active count.
	deactivated, err := store.DeactivateActivation(
		ctx,
		licenseID,
		ids["B"],
		now.Add(3*time.Hour),
	)
	if err != nil || !deactivated {
		t.Fatalf("DeactivateActivation(B): deactivated=%v err=%v", deactivated, err)
	}

	id, already, used, limit, err = store.ActivateDevice(
		ctx,
		licenseID,
		max,
		licensing.InternalActivation{DeviceID: "A"},
		now.Add(4*time.Hour),
	)
	if err != nil {
		t.Fatalf("reactivating A after deactivating B: %v", err)
	}
	if id != ids["A"] || !already || limit || used != 2 {
		t.Fatalf(
			"reactivating A with B inactive: id=%q already=%v used=%d limit=%v",
			id,
			already,
			used,
			limit,
		)
	}

	// Reactivating the previously deactivated device must reuse its ID
	// and restore the active count to three.
	id, already, used, limit, err = store.ActivateDevice(
		ctx,
		licenseID,
		max,
		licensing.InternalActivation{
			DeviceID:   "B",
			DeviceName: "Restored B",
		},
		now.Add(5*time.Hour),
	)
	if err != nil {
		t.Fatalf("restoring B: %v", err)
	}
	if id != ids["B"] || already || limit || used != 3 {
		t.Fatalf(
			"restoring B: id=%q already=%v used=%d limit=%v",
			id,
			already,
			used,
			limit,
		)
	}

	if active := astra63ListActive(t, store, licenseID); len(active) != 3 {
		t.Fatalf("final active count = %d, want 3", len(active))
	}
}

// LGLIC-12: verify the corrected count also reaches the public provider
// result rather than only the store's ActivateDevice return tuple.
func TestAstra63ProviderIdempotentActivationCount(t *testing.T) {
	ctx := context.Background()
	store := licensing.NewMemoryInternalStore()
	provider := licensing.NewInternalProvider(store)

	const (
		appID = "astra63-app"
		key   = "AAAA-BBBB-CCCC-DDDD"
	)

	store.PutLicense(licensing.InternalLicense{
		AppID:          appID,
		Key:            key,
		MaxActivations: 3,
	})

	devices := []string{"A", "B", "C"}
	ids := make(map[string]string)

	for i, device := range devices {
		result, err := provider.Activate(ctx, licensing.ActivateRequest{
			AppID:      appID,
			LicenseKey: key,
			DeviceID:   device,
		})
		if err != nil || !result.Valid {
			t.Fatalf("Activate(%s): result=%+v err=%v", device, result, err)
		}
		if result.ActivationsUsed == nil || *result.ActivationsUsed != i+1 {
			t.Fatalf("initial count for %s is incorrect: %+v", device, result)
		}
		ids[device] = result.ActivationID
	}

	for _, device := range devices {
		result, err := provider.Activate(ctx, licensing.ActivateRequest{
			AppID:      appID,
			LicenseKey: key,
			DeviceID:   device,
		})
		if err != nil || !result.Valid {
			t.Fatalf("reactivating %s: result=%+v err=%v", device, result, err)
		}
		if result.ActivationID != ids[device] {
			t.Errorf(
				"device %s: ActivationID = %q, want %q",
				device,
				result.ActivationID,
				ids[device],
			)
		}
		if result.ActivationsUsed == nil {
			t.Fatalf("device %s: ActivationsUsed is nil", device)
		}
		if *result.ActivationsUsed != 3 {
			t.Errorf(
				"device %s: ActivationsUsed = %d, want 3",
				device,
				*result.ActivationsUsed,
			)
		}
		if result.MaxActivations == nil || *result.MaxActivations != 3 {
			t.Errorf("device %s: incorrect MaxActivations: %+v", device, result)
		}
	}
}
