# laravel-go-licensing

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-licensing.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-licensing)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Desktop licensing & activation engine for Go and Laravel for Go (`go.laravel.com`): license key generation & masking, multi-provider (`INTERNAL`, `POLAR`, `LEMONSQUEEZY`) activate/validate/deactivate adapters, multi-seat machine-limit math, trial tracking & expiry calculations, HMAC magic-link & resume tokens, brute-force-guarded OTP customer portal management, desktop billing-state resolution, and privacy config scrubbing.

## Installation

```bash
go get github.com/kitze/laravel-go-licensing
```

## Key Features

- **License Keys & Masking:** Ambiguity-free `XXXX-XXXX-XXXX-XXXX` key generation, key normalization, audit-safe `MaskLicenseKeyHint`, portal key masking, and device fingerprint sanitization.
- **Multi-Provider Licensing Engine:** Unified `Provider` interface and `Engine` dispatcher with built-in `InternalProvider` (pluggable `InternalStore` + thread-safe `MemoryInternalStore`), `PolarProvider` (with benefit/product allowlisting), and `LemonSqueezyProvider` (with store/product allowlisting).
- **Multi-Seat Machine Limits:** Exact owner vs. member seat reservation math (`CalculateSeatDetails`, `CanOwnerActivateSubscription`, `CanMemberActivate`, `HasLicenseActivationsLeft`, default 3 devices/seat).
- **Trials & Entitlements:** Machine trial status with ceiling days-left math, trial extension, 3-day ending & winback UTC date windows, machine hostname cleanup, grace-period entitlement checks, and HMAC plan metadata signing.
- **Magic Links & OTP Customer Portal:** Constant-time HMAC-SHA256 magic tokens, domain-separated resume tokens, sliding-window rate limiter with `Release`, brute-force lockout `FailureTracker`, and `PortalManager` storing SHA-256 hashed sessions.
- **Desktop Billing State & Privacy Scrubber:** Multi-provider `ComputeDesktopBillingState` & `NeedsPaymentUpdate`, recursive `ScrubConfigSnapshot` (stripping secrets, redacting Bearer/JWT/emails/home paths), and keyed HMAC `IPHasher`.
- **Laravel for Go Integration:** `licensing.New(...)` registers `*licensing.Package`, `*licensing.Engine`, and `*licensing.PortalManager`.

## Quick Start

### Multi-Provider Activation Engine

```go
package main

import (
	"context"
	"fmt"

	licensing "github.com/kitze/laravel-go-licensing"
)

func main() {
	store := licensing.NewMemoryInternalStore()
	key, _ := licensing.GenerateLicenseKey()
	store.PutLicense(licensing.InternalLicense{
		AppID:                 "my-app",
		Key:                   key,
		Status:                licensing.StatusActive,
		MaxActivations:        3,
		AllowUserDeactivation: true,
	})

	engine := licensing.NewEngine(licensing.NewInternalProvider(store))
	res, err := engine.Activate(context.Background(), licensing.ProviderInternal, licensing.ActivateRequest{
		AppID:      "my-app",
		LicenseKey: key,
		DeviceID:   "hw-fingerprint-01",
		DeviceName: "MacBook Pro",
	})
	fmt.Println(res.Valid, res.ActivationID, err)
}
```

### Laravel for Go Integration

```go
package bootstrap

import (
	licensing "github.com/kitze/laravel-go-licensing"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			licensing.New(),
		},
	}
}

// Retrieve inside any Laravel handler:
// engine := licensing.EngineFrom(r)
// portal := licensing.PortalFrom(r)
```

## API Overview

| Area | Key Symbols |
| --- | --- |
| Keys & Devices | `GenerateLicenseKey`, `GenerateLicenseKeyWithOptions`, `NormalizeLicenseKey`, `MaskLicenseKeyHint`, `MaskPortalLicenseKey`, `NormalizeFingerprint`, `CleanDeviceField` |
| Providers & Engine | `NewEngine`, `Provider`, `NewInternalProvider`, `NewMemoryInternalStore`, `NewPolarProvider`, `NewLemonSqueezyProvider`, `CheckLicenseStatus` |
| Multi-Seat Math | `CalculateSeatDetails`, `CanOwnerActivateSubscription`, `CanMemberActivate`, `HasLicenseActivationsLeft` |
| Trials & Plans | `ComputeTrialStatus`, `StartTrial`, `ExtendTrial`, `TrialEndingTargetDate`, `TrialWinbackTargetDates`, `DaysUntilUTCDate`, `CleanMachineLabel`, `IsEntitlementActive`, `SignPlanMetadata`, `VerifyPlanSignature` |
| Portal & Tokens | `CreateMagicToken`, `VerifyMagicToken`, `NonceStillRedeemable`, `SignResumeToken`, `VerifyResumeToken`, `NewPortalManager`, `NewMemoryPortalStore`, `NewSlidingWindowLimiter`, `NewFailureTracker` |
| Billing & Privacy | `ComputeDesktopBillingState`, `StateForSubscription`, `LatestPausedReason`, `NeedsPaymentUpdate`, `ScrubConfigSnapshot`, `ScrubConfigString`, `IsSensitiveConfigKey`, `IPHasher` |
| Laravel Package | `New`, `From`, `EngineFrom`, `PortalFrom` |

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
