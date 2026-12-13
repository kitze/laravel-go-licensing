package licensing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// ProviderKind identifies a licensing backend provider.
type ProviderKind string

const (
	ProviderNone         ProviderKind = "NONE"
	ProviderInternal     ProviderKind = "INTERNAL"
	ProviderPolar        ProviderKind = "POLAR"
	ProviderLemonSqueezy ProviderKind = "LEMONSQUEEZY"
)

// LicenseStatus identifies the lifecycle state of a license key.
type LicenseStatus string

const (
	StatusActive    LicenseStatus = "ACTIVE"
	StatusSuspended LicenseStatus = "SUSPENDED"
	StatusRevoked   LicenseStatus = "REVOKED"
	StatusExpired   LicenseStatus = "EXPIRED"
)

// Standardized error codes returned in LicenseResult.ErrorCode.
const (
	CodeLicenseNotFound          = "LICENSE_NOT_FOUND"
	CodeLicenseRevoked           = "LICENSE_REVOKED"
	CodeLicenseSuspended         = "LICENSE_SUSPENDED"
	CodeLicenseExpired           = "LICENSE_EXPIRED"
	CodeActivationLimitReached   = "ACTIVATION_LIMIT_REACHED"
	CodeNotActivated             = "NOT_ACTIVATED"
	CodeDeviceMismatch           = "DEVICE_MISMATCH"
	CodeSelfDeactivationDisabled = "SELF_DEACTIVATION_DISABLED"
	CodeProductNotAllowed        = "PRODUCT_NOT_ALLOWED"
	CodeBenefitNotAllowed        = "BENEFIT_NOT_ALLOWED"
	CodeInvalidRequest           = "INVALID_REQUEST"
	CodeProviderUnavailable      = "PROVIDER_UNAVAILABLE"
)

var (
	// ErrProviderNotConfigured is returned when no adapter is registered for a provider.
	ErrProviderNotConfigured = errors.New("licensing: provider not configured")
	// ErrUpstreamUnavailable indicates a transient provider or storage outage.
	ErrUpstreamUnavailable = errors.New("licensing: upstream provider unavailable")
)

// ActivateRequest requests activation of a license key on a device/instance.
type ActivateRequest struct {
	AppID      string
	LicenseKey string
	DeviceID   string
	DeviceName string
	IPAddress  string
	UserAgent  string
	PortalURL  string
	Meta       map[string]any
}

// ValidateRequest validates an existing license key (and optional activation/device).
type ValidateRequest struct {
	AppID        string
	LicenseKey   string
	ActivationID string
	DeviceID     string
}

// DeactivateRequest revokes a specific activation slot.
type DeactivateRequest struct {
	AppID        string
	LicenseKey   string
	ActivationID string
}

// LicenseResult is the normalized result across INTERNAL, POLAR, and LEMONSQUEEZY adapters.
type LicenseResult struct {
	Valid           bool           `json:"valid"`
	Message         string         `json:"message"`
	ErrorCode       string         `json:"error_code,omitempty"`
	ActivationID    string         `json:"activation_id,omitempty"`
	Status          LicenseStatus  `json:"status,omitempty"`
	ExpiresAt       *time.Time     `json:"expires_at,omitempty"`
	ActivationsUsed *int           `json:"activations_used,omitempty"`
	MaxActivations  *int           `json:"max_activations,omitempty"`
	Meta            map[string]any `json:"meta,omitempty"`
}

// Provider defines the multi-provider licensing contract.
type Provider interface {
	Kind() ProviderKind
	Activate(ctx context.Context, req ActivateRequest) (LicenseResult, error)
	Validate(ctx context.Context, req ValidateRequest) (LicenseResult, error)
	Deactivate(ctx context.Context, req DeactivateRequest) (LicenseResult, error)
}

// Engine routes license operations to registered Provider adapters.
type Engine struct {
	mu        sync.RWMutex
	providers map[ProviderKind]Provider
}

// NewEngine creates a multi-provider licensing Engine with optional initial providers.
func NewEngine(providers ...Provider) *Engine {
	e := &Engine{providers: make(map[ProviderKind]Provider, len(providers))}
	for _, p := range providers {
		if p != nil {
			e.providers[p.Kind()] = p
		}
	}
	return e
}

// Register registers or replaces a Provider adapter by its Kind().
func (e *Engine) Register(p Provider) {
	if p == nil {
		return
	}
	e.mu.Lock()
	e.providers[p.Kind()] = p
	e.mu.Unlock()
}

// Provider returns the registered adapter for kind.
func (e *Engine) Provider(kind ProviderKind) (Provider, bool) {
	e.mu.RLock()
	p, ok := e.providers[kind]
	e.mu.RUnlock()
	return p, ok
}

// Activate dispatches activation to the adapter registered for kind.
func (e *Engine) Activate(ctx context.Context, kind ProviderKind, req ActivateRequest) (LicenseResult, error) {
	p, ok := e.Provider(kind)
	if !ok {
		return LicenseResult{}, fmt.Errorf("%w: %s", ErrProviderNotConfigured, kind)
	}
	return p.Activate(ctx, req)
}

// Validate dispatches validation to the adapter registered for kind.
func (e *Engine) Validate(ctx context.Context, kind ProviderKind, req ValidateRequest) (LicenseResult, error) {
	p, ok := e.Provider(kind)
	if !ok {
		return LicenseResult{}, fmt.Errorf("%w: %s", ErrProviderNotConfigured, kind)
	}
	return p.Validate(ctx, req)
}

// Deactivate dispatches deactivation to the adapter registered for kind.
func (e *Engine) Deactivate(ctx context.Context, kind ProviderKind, req DeactivateRequest) (LicenseResult, error) {
	p, ok := e.Provider(kind)
	if !ok {
		return LicenseResult{}, fmt.Errorf("%w: %s", ErrProviderNotConfigured, kind)
	}
	return p.Deactivate(ctx, req)
}

// CheckLicenseStatus returns a failing LicenseResult if status is not ACTIVE
// or expiresAt is in the past, or nil if the license is currently active.
func CheckLicenseStatus(status LicenseStatus, expiresAt *time.Time, now time.Time) *LicenseResult {
	switch status {
	case StatusRevoked:
		return &LicenseResult{Valid: false, Status: status, ErrorCode: CodeLicenseRevoked, Message: "This license has been revoked"}
	case StatusSuspended:
		return &LicenseResult{Valid: false, Status: status, ErrorCode: CodeLicenseSuspended, Message: "This license is suspended"}
	case StatusExpired:
		return &LicenseResult{Valid: false, Status: status, ErrorCode: CodeLicenseExpired, Message: "This license has expired"}
	}
	if expiresAt != nil && now.UTC().After(*expiresAt) {
		return &LicenseResult{Valid: false, Status: StatusExpired, ErrorCode: CodeLicenseExpired, Message: "This license has expired", ExpiresAt: expiresAt}
	}
	return nil
}

// --- INTERNAL Provider Adapter ---

// InternalLicense represents an internally issued license key.
type InternalLicense struct {
	ID                    string
	AppID                 string
	Key                   string
	CustomerEmail         string
	Status                LicenseStatus
	MaxActivations        int
	AllowUserDeactivation bool
	ExpiresAt             *time.Time
}

// InternalActivation represents one device activation of an InternalLicense.
type InternalActivation struct {
	ID            string
	LicenseID     string
	DeviceID      string
	DeviceName    string
	IPAddress     string
	UserAgent     string
	CreatedAt     time.Time
	LastSeenAt    time.Time
	DeactivatedAt *time.Time
}

// InternalStore is the persistence interface for InternalProvider.
// Implementations should serialize ActivateDevice per license (e.g. SELECT ... FOR UPDATE)
// so concurrent requests cannot race past MaxActivations.
type InternalStore interface {
	FindLicense(ctx context.Context, appID, key string) (*InternalLicense, error)
	ListActiveActivations(ctx context.Context, licenseID string) ([]InternalActivation, error)
	ActivateDevice(ctx context.Context, licenseID string, maxActivations int, act InternalActivation, now time.Time) (activationID string, alreadyActive bool, usedAfter int, limitReached bool, err error)
	TouchActivation(ctx context.Context, activationID string, now time.Time) error
	DeactivateActivation(ctx context.Context, licenseID, activationID string, now time.Time) (bool, error)
}

// DefaultMaxInactiveHistory is the default number of deactivated device records retained per
// license in MemoryInternalStore to support activation-ID reuse without unbounded memory growth.
const DefaultMaxInactiveHistory = 64

type licenseActivationIndex struct {
	active        map[string]*InternalActivation // deviceID -> active activation
	activeByID    map[string]*InternalActivation // activationID -> active activation
	inactive      map[string]*InternalActivation // deviceID -> latest inactive activation
	inactiveOrder []string                       // FIFO deviceIDs for bounded inactive eviction
}

// MemoryInternalStore is a thread-safe in-memory InternalStore suitable for tests
// and single-node deployments.
type MemoryInternalStore struct {
	mu                 sync.Mutex
	licenses           map[string]InternalLicense         // key: appID + "\x00" + normalizedKey
	licenseKeysByID    map[string]string                  // license ID -> composite key
	activations        map[string]*licenseActivationIndex // license ID -> active/inactive indexes
	activationByID     map[string]*InternalActivation     // activation ID -> activation record
	nextID             int64
	maxInactiveHistory int
	maxInactiveSet     bool
}

// NewMemoryInternalStore creates an empty in-memory InternalStore.
func NewMemoryInternalStore() *MemoryInternalStore {
	return &MemoryInternalStore{
		licenses:           make(map[string]InternalLicense),
		licenseKeysByID:    make(map[string]string),
		activations:        make(map[string]*licenseActivationIndex),
		activationByID:     make(map[string]*InternalActivation),
		maxInactiveHistory: DefaultMaxInactiveHistory,
		maxInactiveSet:     true,
	}
}

func (s *MemoryInternalStore) ensureInitLocked() {
	if s.licenses == nil {
		s.licenses = make(map[string]InternalLicense)
	}
	if s.licenseKeysByID == nil {
		s.licenseKeysByID = make(map[string]string)
		for key, existing := range s.licenses {
			s.licenseKeysByID[existing.ID] = key
		}
	}
	if s.activations == nil {
		s.activations = make(map[string]*licenseActivationIndex)
	}
	if s.activationByID == nil {
		s.activationByID = make(map[string]*InternalActivation)
	}
	if !s.maxInactiveSet {
		s.maxInactiveHistory = DefaultMaxInactiveHistory
		s.maxInactiveSet = true
	}
}

func (s *MemoryInternalStore) getOrCreateIndexLocked(licenseID string) *licenseActivationIndex {
	idx, ok := s.activations[licenseID]
	if !ok {
		idx = &licenseActivationIndex{
			active:     make(map[string]*InternalActivation),
			activeByID: make(map[string]*InternalActivation),
			inactive:   make(map[string]*InternalActivation),
		}
		s.activations[licenseID] = idx
	}
	return idx
}

func (s *MemoryInternalStore) evictExcessInactiveLocked(idx *licenseActivationIndex) {
	limit := s.maxInactiveHistory
	if limit <= 0 {
		for devID, rec := range idx.inactive {
			delete(s.activationByID, rec.ID)
			delete(idx.inactive, devID)
		}
		idx.inactiveOrder = nil
		return
	}
	for len(idx.inactive) > limit && len(idx.inactiveOrder) > 0 {
		devID := idx.inactiveOrder[0]
		idx.inactiveOrder = idx.inactiveOrder[1:]
		if rec, ok := idx.inactive[devID]; ok {
			delete(idx.inactive, devID)
			delete(s.activationByID, rec.ID)
		}
	}
	if len(idx.inactiveOrder) > 2*limit && len(idx.inactiveOrder) > 64 {
		s.compactInactiveOrderLocked(idx)
	}
}

func (s *MemoryInternalStore) compactInactiveOrderLocked(idx *licenseActivationIndex) {
	if len(idx.inactive) == 0 {
		idx.inactiveOrder = nil
		return
	}
	seen := make(map[string]struct{}, len(idx.inactive))
	compacted := make([]string, 0, len(idx.inactive))
	for i := len(idx.inactiveOrder) - 1; i >= 0; i-- {
		devID := idx.inactiveOrder[i]
		if _, alive := idx.inactive[devID]; !alive {
			continue
		}
		if _, dup := seen[devID]; dup {
			continue
		}
		seen[devID] = struct{}{}
		compacted = append(compacted, devID)
	}
	slices.Reverse(compacted)
	idx.inactiveOrder = compacted
}

// SetMaxInactiveHistory sets the maximum number of deactivated historical device records retained
// per license (0 disables retention of deactivated history).
func (s *MemoryInternalStore) SetMaxInactiveHistory(limit int) {
	if limit < 0 {
		limit = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	s.maxInactiveHistory = limit
	s.maxInactiveSet = true
	for _, idx := range s.activations {
		s.evictExcessInactiveLocked(idx)
	}
}

// PruneInactiveActivations removes retained deactivated records whose DeactivatedAt is at or
// before olderThan and returns the number of records removed.
func (s *MemoryInternalStore) PruneInactiveActivations(olderThan time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	pruned := 0
	for _, idx := range s.activations {
		for devID, rec := range idx.inactive {
			if rec.DeactivatedAt != nil && !rec.DeactivatedAt.After(olderThan) {
				delete(idx.inactive, devID)
				delete(s.activationByID, rec.ID)
				pruned++
			}
		}
		if pruned > 0 {
			s.compactInactiveOrderLocked(idx)
		}
	}
	return pruned
}

// InactiveHistoryCount returns the number of deactivated historical device records currently
// retained for licenseID.
func (s *MemoryInternalStore) InactiveHistoryCount(licenseID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.activations[licenseID]
	if !ok {
		return 0
	}
	return len(idx.inactive)
}

func cloneInternalLicenseExpiry(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

// PutLicense inserts or updates a license in the memory store.
func (s *MemoryInternalStore) PutLicense(lic InternalLicense) {
	lic.Key = NormalizeLicenseKey(lic.Key)
	compositeKey := lic.AppID + "\x00" + lic.Key

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()

	if old, ok := s.licenses[compositeKey]; ok {
		// License identity is stable across updates so existing activations stay attached.
		lic.ID = old.ID
	} else if _, taken := s.licenseKeysByID[lic.ID]; lic.ID == "" || taken {
		// Explicit and auto-generated IDs must never collide and share activation slices.
		for {
			s.nextID++
			lic.ID = fmt.Sprintf("lic_%d", s.nextID)
			if _, exists := s.licenseKeysByID[lic.ID]; !exists {
				break
			}
		}
	}

	if lic.Status == "" {
		lic.Status = StatusActive
	}
	if lic.MaxActivations <= 0 {
		lic.MaxActivations = DefaultMaxActivationsPerUser
	}
	lic.ExpiresAt = cloneInternalLicenseExpiry(lic.ExpiresAt)
	s.licenses[compositeKey] = lic
	s.licenseKeysByID[lic.ID] = compositeKey
}

func (s *MemoryInternalStore) FindLicense(_ context.Context, appID, key string) (*InternalLicense, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lic, ok := s.licenses[appID+"\x00"+NormalizeLicenseKey(key)]
	if !ok {
		return nil, nil
	}
	lic.ExpiresAt = cloneInternalLicenseExpiry(lic.ExpiresAt)
	return &lic, nil
}

func (s *MemoryInternalStore) ListActiveActivations(_ context.Context, licenseID string) ([]InternalActivation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.activations[licenseID]
	if !ok || len(idx.active) == 0 {
		return nil, nil
	}
	out := make([]InternalActivation, 0, len(idx.active))
	for _, rec := range idx.active {
		out = append(out, *rec)
	}
	return out, nil
}

func (s *MemoryInternalStore) ActivateDevice(_ context.Context, licenseID string, maxActivations int, act InternalActivation, now time.Time) (string, bool, int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()

	idx := s.getOrCreateIndexLocked(licenseID)

	if existing, ok := idx.active[act.DeviceID]; ok {
		existing.DeviceName = act.DeviceName
		if now.After(existing.LastSeenAt) {
			existing.LastSeenAt = now
		}
		return existing.ID, true, len(idx.active), false, nil
	}

	activeCount := len(idx.active)
	if activeCount >= maxActivations {
		return "", false, activeCount, true, nil
	}

	if hist, ok := idx.inactive[act.DeviceID]; ok {
		delete(idx.inactive, act.DeviceID)
		hist.CreatedAt = now
		if now.After(hist.LastSeenAt) {
			hist.LastSeenAt = now
		}
		hist.DeactivatedAt = nil
		hist.DeviceName = act.DeviceName
		hist.IPAddress = act.IPAddress
		hist.UserAgent = act.UserAgent
		idx.active[act.DeviceID] = hist
		idx.activeByID[hist.ID] = hist
		s.activationByID[hist.ID] = hist
		return hist.ID, false, len(idx.active), false, nil
	}

	s.nextID++
	id := fmt.Sprintf("act_%d", s.nextID)
	rec := &InternalActivation{
		ID:            id,
		LicenseID:     licenseID,
		DeviceID:      act.DeviceID,
		DeviceName:    act.DeviceName,
		IPAddress:     act.IPAddress,
		UserAgent:     act.UserAgent,
		CreatedAt:     now,
		LastSeenAt:    now,
		DeactivatedAt: nil,
	}
	idx.active[act.DeviceID] = rec
	idx.activeByID[rec.ID] = rec
	s.activationByID[rec.ID] = rec
	return id, false, len(idx.active), false, nil
}

func (s *MemoryInternalStore) TouchActivation(_ context.Context, activationID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.activationByID[activationID]; ok {
		if now.After(rec.LastSeenAt) {
			rec.LastSeenAt = now
		}
	}
	return nil
}

func (s *MemoryInternalStore) DeactivateActivation(_ context.Context, licenseID, activationID string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()

	idx, ok := s.activations[licenseID]
	if !ok {
		return false, nil
	}
	rec, ok := idx.activeByID[activationID]
	if !ok || rec.DeactivatedAt != nil {
		return false, nil
	}
	t := now
	rec.DeactivatedAt = &t
	delete(idx.active, rec.DeviceID)
	delete(idx.activeByID, rec.ID)

	if s.maxInactiveHistory > 0 {
		if old, replaced := idx.inactive[rec.DeviceID]; replaced && old.ID != rec.ID {
			delete(s.activationByID, old.ID)
		}
		idx.inactive[rec.DeviceID] = rec
		idx.inactiveOrder = append(idx.inactiveOrder, rec.DeviceID)
		s.evictExcessInactiveLocked(idx)
	} else {
		delete(s.activationByID, rec.ID)
	}
	return true, nil
}

// InternalProvider implements Provider using an InternalStore.
type InternalProvider struct {
	Store InternalStore
	Now   func() time.Time
}

// NewInternalProvider constructs an InternalProvider (using MemoryInternalStore if store is nil).
func NewInternalProvider(store InternalStore) *InternalProvider {
	if store == nil {
		store = NewMemoryInternalStore()
	}
	return &InternalProvider{Store: store, Now: time.Now}
}

func (p *InternalProvider) Kind() ProviderKind { return ProviderInternal }

func (p *InternalProvider) nowUTC() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *InternalProvider) Activate(ctx context.Context, req ActivateRequest) (LicenseResult, error) {
	lic, err := p.Store.FindLicense(ctx, req.AppID, req.LicenseKey)
	if err != nil {
		return LicenseResult{}, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	if lic == nil {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseNotFound, Message: "License key not found"}, nil
	}
	now := p.nowUTC()
	if stErr := CheckLicenseStatus(lic.Status, lic.ExpiresAt, now); stErr != nil {
		return *stErr, nil
	}
	actID, alreadyActive, used, limitReached, err := p.Store.ActivateDevice(ctx, lic.ID, lic.MaxActivations, InternalActivation{
		DeviceID:   strings.TrimSpace(req.DeviceID),
		DeviceName: CleanDeviceField(req.DeviceName),
		IPAddress:  strings.TrimSpace(req.IPAddress),
		UserAgent:  CleanDeviceField(req.UserAgent),
	}, now)
	if err != nil {
		return LicenseResult{}, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	maxAct := lic.MaxActivations
	if limitReached {
		msg := fmt.Sprintf("This license is already active on %d devices", maxAct)
		if req.PortalURL != "" {
			msg += fmt.Sprintf(". Deactivate one at %s", req.PortalURL)
		}
		return LicenseResult{
			Valid:           false,
			Status:          lic.Status,
			ErrorCode:       CodeActivationLimitReached,
			ActivationsUsed: &used,
			MaxActivations:  &maxAct,
			Message:         msg,
		}, nil
	}
	msg := "License activated successfully"
	if alreadyActive {
		msg = "Device already activated"
	}
	return LicenseResult{
		Valid:           true,
		Status:          lic.Status,
		ActivationID:    actID,
		ExpiresAt:       lic.ExpiresAt,
		ActivationsUsed: &used,
		MaxActivations:  &maxAct,
		Message:         msg,
	}, nil
}

func (p *InternalProvider) Validate(ctx context.Context, req ValidateRequest) (LicenseResult, error) {
	lic, err := p.Store.FindLicense(ctx, req.AppID, req.LicenseKey)
	if err != nil {
		return LicenseResult{}, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	if lic == nil {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseNotFound, Message: "License key not found"}, nil
	}
	now := p.nowUTC()
	if stErr := CheckLicenseStatus(lic.Status, lic.ExpiresAt, now); stErr != nil {
		return *stErr, nil
	}
	active, err := p.Store.ListActiveActivations(ctx, lic.ID)
	if err != nil {
		return LicenseResult{}, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	used := len(active)
	maxAct := lic.MaxActivations
	deviceID := strings.TrimSpace(req.DeviceID)

	var matched *InternalActivation
	for i := range active {
		if req.ActivationID != "" && active[i].ID == req.ActivationID {
			matched = &active[i]
			break
		}
		if req.ActivationID == "" && deviceID != "" && active[i].DeviceID == deviceID {
			matched = &active[i]
			break
		}
	}
	if matched == nil {
		return LicenseResult{
			Valid:           false,
			Status:          lic.Status,
			ErrorCode:       CodeNotActivated,
			ActivationsUsed: &used,
			MaxActivations:  &maxAct,
			Message:         "This device is not activated for this license",
		}, nil
	}
	if deviceID != "" && matched.DeviceID != deviceID {
		return LicenseResult{
			Valid:           false,
			Status:          lic.Status,
			ErrorCode:       CodeDeviceMismatch,
			ActivationsUsed: &used,
			MaxActivations:  &maxAct,
			Message:         "This activation belongs to a different device",
		}, nil
	}
	_ = p.Store.TouchActivation(ctx, matched.ID, now)
	return LicenseResult{
		Valid:           true,
		Status:          lic.Status,
		ActivationID:    matched.ID,
		ExpiresAt:       lic.ExpiresAt,
		ActivationsUsed: &used,
		MaxActivations:  &maxAct,
		Message:         "License is valid",
	}, nil
}

func (p *InternalProvider) Deactivate(ctx context.Context, req DeactivateRequest) (LicenseResult, error) {
	lic, err := p.Store.FindLicense(ctx, req.AppID, req.LicenseKey)
	if err != nil {
		return LicenseResult{}, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	if lic == nil {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseNotFound, Message: "License key not found"}, nil
	}
	if !lic.AllowUserDeactivation {
		return LicenseResult{
			Valid:     false,
			ErrorCode: CodeSelfDeactivationDisabled,
			Message:   "Self-deactivation is not allowed for this license",
		}, nil
	}
	ok, err := p.Store.DeactivateActivation(ctx, lic.ID, req.ActivationID, p.nowUTC())
	if err != nil {
		return LicenseResult{}, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	if !ok {
		return LicenseResult{Valid: false, ErrorCode: CodeNotActivated, Message: "Activation not found"}, nil
	}
	return LicenseResult{Valid: true, Message: "License deactivated successfully"}, nil
}

// --- POLAR Provider Adapter ---

// DefaultPolarAPIVersion is the default Polar-Version API header sent by PolarProvider.
const DefaultPolarAPIVersion = "2026-10"

// PolarProviderConfig configures PolarProvider.
type PolarProviderConfig struct {
	BaseURL           string // defaults to https://api.polar.sh
	APIVersion        string // defaults to DefaultPolarAPIVersion ("2026-10")
	AccessToken       string
	OrganizationID    string
	AllowedBenefitIDs []string
	AllowedProductIDs []string
	HTTPClient        *http.Client
}

// PolarProvider adapts Polar.sh v1 license key activation/validation/deactivation endpoints.
type PolarProvider struct {
	cfg        PolarProviderConfig
	httpClient *http.Client
}

// NewPolarProvider constructs a PolarProvider.
func NewPolarProvider(cfg PolarProviderConfig) *PolarProvider {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.polar.sh"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.APIVersion = strings.TrimSpace(cfg.APIVersion)
	if cfg.APIVersion == "" {
		cfg.APIVersion = DefaultPolarAPIVersion
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 12 * time.Second}
	}
	return &PolarProvider{cfg: cfg, httpClient: hc}
}

func (p *PolarProvider) apiVersion() string {
	if v := strings.TrimSpace(p.cfg.APIVersion); v != "" {
		return v
	}
	return DefaultPolarAPIVersion
}

func (p *PolarProvider) Kind() ProviderKind { return ProviderPolar }

func (p *PolarProvider) postPolar(ctx context.Context, path string, body any, dst any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Polar-Version", p.apiVersion())
	if tok := strings.TrimSpace(p.cfg.AccessToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return resp.StatusCode, respBody, fmt.Errorf("%w: polar HTTP %d", ErrUpstreamUnavailable, resp.StatusCode)
	}
	if dst != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, dst); err != nil {
			return resp.StatusCode, respBody, fmt.Errorf("%w: decode polar json: %w", ErrUpstreamUnavailable, err)
		}
	}
	return resp.StatusCode, respBody, nil
}

func (p *PolarProvider) checkBenefitAllowed(ctx context.Context, benefitID string) (bool, string, error) {
	if len(p.cfg.AllowedBenefitIDs) > 0 {
		if benefitID == "" || !slices.Contains(p.cfg.AllowedBenefitIDs, benefitID) {
			return false, CodeBenefitNotAllowed, nil
		}
	}
	if len(p.cfg.AllowedProductIDs) == 0 || benefitID == "" {
		return true, "", nil
	}
	apiURL := fmt.Sprintf("%s/v1/products?organization_id=%s&benefit_id=%s&limit=100",
		p.cfg.BaseURL, url.QueryEscape(p.cfg.OrganizationID), url.QueryEscape(benefitID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Polar-Version", p.apiVersion())
	if tok := strings.TrimSpace(p.cfg.AccessToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return false, "", fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, "", fmt.Errorf("%w: polar products HTTP %d", ErrUpstreamUnavailable, resp.StatusCode)
	}
	var payload struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload); err != nil {
		return false, "", fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	for _, item := range payload.Items {
		if slices.Contains(p.cfg.AllowedProductIDs, item.ID) {
			return true, "", nil
		}
	}
	return false, CodeProductNotAllowed, nil
}

type polarErrorPayload struct {
	Error  string          `json:"error"`
	Detail json.RawMessage `json:"detail"`
}

func classifyPolarActivationError(raw []byte) (isLimit bool, detailMsg string) {
	if len(raw) == 0 {
		return false, ""
	}
	var payload polarErrorPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return false, ""
	}
	errLower := strings.ToLower(strings.TrimSpace(payload.Error))
	if strings.Contains(errLower, "activation") && strings.Contains(errLower, "limit") {
		isLimit = true
	}

	var detailStr string
	if len(payload.Detail) > 0 {
		if err := json.Unmarshal(payload.Detail, &detailStr); err == nil {
			detailMsg = strings.TrimSpace(detailStr)
			lower := strings.ToLower(detailMsg)
			if strings.Contains(lower, "activation limit") ||
				strings.Contains(lower, "limit_activations") ||
				(strings.Contains(lower, "activation") && (strings.Contains(lower, "limit") || strings.Contains(lower, "maximum"))) {
				isLimit = true
			}
		} else {
			var items []struct {
				Msg string `json:"msg"`
			}
			if err := json.Unmarshal(payload.Detail, &items); err == nil && len(items) > 0 {
				msgs := make([]string, 0, len(items))
				for _, item := range items {
					if m := strings.TrimSpace(item.Msg); m != "" {
						msgs = append(msgs, m)
					}
				}
				detailMsg = strings.Join(msgs, "; ")
			}
		}
	}
	return isLimit, detailMsg
}

func (p *PolarProvider) rollbackActivation(ctx context.Context, licenseKey, activationID string) error {
	if strings.TrimSpace(activationID) == "" {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	res, err := p.Deactivate(cleanupCtx, DeactivateRequest{
		LicenseKey:   licenseKey,
		ActivationID: activationID,
	})
	if err != nil {
		return err
	}
	if !res.Valid && res.ErrorCode != CodeLicenseNotFound {
		return fmt.Errorf("%s", res.Message)
	}
	return nil
}

func (p *PolarProvider) Activate(ctx context.Context, req ActivateRequest) (LicenseResult, error) {
	label := strings.TrimSpace(req.DeviceName)
	if label == "" {
		label = "App Activation"
	}
	payload := map[string]any{
		"key":             strings.TrimSpace(req.LicenseKey),
		"organization_id": p.cfg.OrganizationID,
		"label":           label,
	}
	if len(req.Meta) > 0 {
		payload["meta"] = req.Meta
	}
	var parsed struct {
		ID         string `json:"id"`
		LicenseKey struct {
			BenefitID        string `json:"benefit_id"`
			Status           string `json:"status"`
			LimitActivations *int   `json:"limit_activations"`
		} `json:"license_key"`
	}
	status, raw, err := p.postPolar(ctx, "/v1/customer-portal/license-keys/activate", payload, &parsed)
	if err != nil {
		return LicenseResult{}, err
	}
	if status == http.StatusNotFound {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseNotFound, Message: "License not found"}, nil
	}
	if status < 200 || status >= 300 {
		isLimit, detail := classifyPolarActivationError(raw)
		if isLimit {
			return LicenseResult{Valid: false, ErrorCode: CodeActivationLimitReached, Message: "Activation limit reached"}, nil
		}
		if status == http.StatusUnprocessableEntity || status == http.StatusBadRequest {
			msg := detail
			if msg == "" {
				msg = fmt.Sprintf("Polar activation validation failed (HTTP %d)", status)
			}
			return LicenseResult{Valid: false, ErrorCode: CodeInvalidRequest, Message: msg}, nil
		}
		msg := detail
		if msg == "" {
			msg = fmt.Sprintf("Polar activation failed (HTTP %d)", status)
		}
		return LicenseResult{Valid: false, Message: msg}, nil
	}
	allowed, code, err := p.checkBenefitAllowed(ctx, parsed.LicenseKey.BenefitID)
	if err != nil {
		if rollbackErr := p.rollbackActivation(ctx, req.LicenseKey, parsed.ID); rollbackErr != nil {
			return LicenseResult{ActivationID: parsed.ID}, fmt.Errorf("%w (rollback deactivation of %s failed: %w)", err, parsed.ID, rollbackErr)
		}
		return LicenseResult{}, err
	}
	if !allowed {
		if rollbackErr := p.rollbackActivation(ctx, req.LicenseKey, parsed.ID); rollbackErr != nil {
			return LicenseResult{
				Valid:        false,
				ErrorCode:    code,
				ActivationID: parsed.ID,
				Message:      "License does not belong to an allowed product",
			}, fmt.Errorf("%w: rollback deactivation of %s failed: %w", ErrUpstreamUnavailable, parsed.ID, rollbackErr)
		}
		return LicenseResult{Valid: false, ErrorCode: code, Message: "License does not belong to an allowed product"}, nil
	}
	return LicenseResult{
		Valid:          true,
		Status:         StatusActive,
		ActivationID:   parsed.ID,
		MaxActivations: parsed.LicenseKey.LimitActivations,
		Message:        "License activated successfully",
	}, nil
}

func (p *PolarProvider) Validate(ctx context.Context, req ValidateRequest) (LicenseResult, error) {
	payload := map[string]any{
		"key":             strings.TrimSpace(req.LicenseKey),
		"organization_id": p.cfg.OrganizationID,
	}
	if req.ActivationID != "" {
		payload["activation_id"] = req.ActivationID
	}
	var parsed struct {
		Status           string     `json:"status"`
		BenefitID        string     `json:"benefit_id"`
		ExpiresAt        *time.Time `json:"expires_at"`
		LimitActivations *int       `json:"limit_activations"`
	}
	status, _, err := p.postPolar(ctx, "/v1/customer-portal/license-keys/validate", payload, &parsed)
	if err != nil {
		return LicenseResult{}, err
	}
	if status == http.StatusNotFound {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseNotFound, Message: "License not found"}, nil
	}
	if status < 200 || status >= 300 {
		return LicenseResult{Valid: false, Message: fmt.Sprintf("Polar validation failed (HTTP %d)", status)}, nil
	}
	if parsed.Status != "granted" {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseRevoked, Message: "License is not active"}, nil
	}
	allowed, code, err := p.checkBenefitAllowed(ctx, parsed.BenefitID)
	if err != nil {
		return LicenseResult{}, err
	}
	if !allowed {
		return LicenseResult{Valid: false, ErrorCode: code, Message: "License does not belong to an allowed product"}, nil
	}
	return LicenseResult{
		Valid:          true,
		Status:         StatusActive,
		ActivationID:   req.ActivationID,
		ExpiresAt:      parsed.ExpiresAt,
		MaxActivations: parsed.LimitActivations,
		Message:        "License is valid",
	}, nil
}

func (p *PolarProvider) Deactivate(ctx context.Context, req DeactivateRequest) (LicenseResult, error) {
	payload := map[string]any{
		"key":             strings.TrimSpace(req.LicenseKey),
		"organization_id": p.cfg.OrganizationID,
		"activation_id":   strings.TrimSpace(req.ActivationID),
	}
	status, _, err := p.postPolar(ctx, "/v1/customer-portal/license-keys/deactivate", payload, nil)
	if err != nil {
		return LicenseResult{}, err
	}
	if status == http.StatusNotFound {
		return LicenseResult{Valid: false, ErrorCode: CodeLicenseNotFound, Message: "License or activation not found"}, nil
	}
	if status < 200 || status >= 300 {
		return LicenseResult{Valid: false, Message: fmt.Sprintf("Polar deactivation failed (HTTP %d)", status)}, nil
	}
	return LicenseResult{Valid: true, Message: "License deactivated successfully"}, nil
}

// --- LEMONSQUEEZY Provider Adapter ---

// LemonSqueezyProviderConfig configures LemonSqueezyProvider.
type LemonSqueezyProviderConfig struct {
	BaseURL           string // defaults to https://api.lemonsqueezy.com
	StoreID           string
	AllowedProductIDs []string
	HTTPClient        *http.Client
}

// LemonSqueezyProvider adapts LemonSqueezy /v1/licenses/{activate,validate,deactivate}.
type LemonSqueezyProvider struct {
	cfg        LemonSqueezyProviderConfig
	httpClient *http.Client
}

// NewLemonSqueezyProvider constructs a LemonSqueezyProvider.
func NewLemonSqueezyProvider(cfg LemonSqueezyProviderConfig) *LemonSqueezyProvider {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.lemonsqueezy.com"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 12 * time.Second}
	}
	return &LemonSqueezyProvider{cfg: cfg, httpClient: hc}
}

func (p *LemonSqueezyProvider) Kind() ProviderKind { return ProviderLemonSqueezy }

func (p *LemonSqueezyProvider) postLS(ctx context.Context, path string, body map[string]string, dst any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%w: %w", ErrUpstreamUnavailable, err)
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return resp.StatusCode, respBody, fmt.Errorf("%w: lemonsqueezy HTTP %d", ErrUpstreamUnavailable, resp.StatusCode)
	}
	if dst != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if err := json.Unmarshal(respBody, dst); err != nil {
				return resp.StatusCode, respBody, fmt.Errorf("%w: decode lemonsqueezy json: %w", ErrUpstreamUnavailable, err)
			}
		} else if len(respBody) > 0 {
			// Best-effort decode for structured 4xx error payloads; non-JSON or empty 4xx bodies
			// remain permanent HTTP client failures rather than transient ErrUpstreamUnavailable.
			_ = json.Unmarshal(respBody, dst)
		}
	}
	return resp.StatusCode, respBody, nil
}

func lsErrorCode(errMsg string) string {
	lower := strings.ToLower(errMsg)
	if strings.Contains(lower, "license_key not found") || strings.Contains(lower, "license key not found") {
		return CodeLicenseNotFound
	}
	if strings.Contains(lower, "activation limit") {
		return CodeActivationLimitReached
	}
	return ""
}

func lsStatusErrorCode(status string) string {
	switch strings.ToLower(status) {
	case "expired":
		return CodeLicenseExpired
	case "disabled":
		return CodeLicenseSuspended
	default:
		return ""
	}
}

func lsHTTPFailureResult(status int, errMsg, keyStatus, fallbackMsg string) LicenseResult {
	code := lsErrorCode(errMsg)
	if code == "" {
		code = lsStatusErrorCode(keyStatus)
	}
	if code == "" {
		switch status {
		case http.StatusNotFound:
			code = CodeLicenseNotFound
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			code = CodeInvalidRequest
		}
	}
	msg := strings.TrimSpace(errMsg)
	if msg == "" {
		if status == http.StatusNotFound {
			msg = "License not found"
		} else if status < 200 || status >= 300 {
			msg = fmt.Sprintf("LemonSqueezy request failed (HTTP %d)", status)
		} else {
			msg = fallbackMsg
		}
	}
	return LicenseResult{Valid: false, ErrorCode: code, Message: msg}
}

func (p *LemonSqueezyProvider) checkMetaAllowed(storeID, productID json.Number) bool {
	if p.cfg.StoreID != "" && storeID.String() != "" && storeID.String() != p.cfg.StoreID {
		return false
	}
	if len(p.cfg.AllowedProductIDs) > 0 && !slices.Contains(p.cfg.AllowedProductIDs, productID.String()) {
		return false
	}
	return true
}

func (p *LemonSqueezyProvider) rollbackActivation(ctx context.Context, licenseKey, instanceID string) error {
	if strings.TrimSpace(instanceID) == "" {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	res, err := p.Deactivate(cleanupCtx, DeactivateRequest{
		LicenseKey:   licenseKey,
		ActivationID: instanceID,
	})
	if err != nil {
		return err
	}
	if !res.Valid && res.ErrorCode != CodeLicenseNotFound {
		return fmt.Errorf("%s", res.Message)
	}
	return nil
}

func (p *LemonSqueezyProvider) Activate(ctx context.Context, req ActivateRequest) (LicenseResult, error) {
	name := strings.TrimSpace(req.DeviceName)
	if name == "" {
		name = strings.TrimSpace(req.DeviceID)
	}
	if name == "" {
		name = "App Activation"
	}
	var parsed struct {
		Activated  bool   `json:"activated"`
		Error      string `json:"error"`
		LicenseKey struct {
			Status          string `json:"status"`
			ActivationLimit *int   `json:"activation_limit"`
			ActivationUsage *int   `json:"activation_usage"`
		} `json:"license_key"`
		Instance struct {
			ID string `json:"id"`
		} `json:"instance"`
		Meta struct {
			StoreID   json.Number `json:"store_id"`
			ProductID json.Number `json:"product_id"`
		} `json:"meta"`
	}
	status, _, err := p.postLS(ctx, "/v1/licenses/activate", map[string]string{
		"license_key":   strings.TrimSpace(req.LicenseKey),
		"instance_name": name,
	}, &parsed)
	if err != nil {
		return LicenseResult{}, err
	}
	if status < 200 || status >= 300 || !parsed.Activated {
		return lsHTTPFailureResult(status, parsed.Error, parsed.LicenseKey.Status, "Failed to activate license"), nil
	}
	if !p.checkMetaAllowed(parsed.Meta.StoreID, parsed.Meta.ProductID) {
		if rollbackErr := p.rollbackActivation(ctx, req.LicenseKey, parsed.Instance.ID); rollbackErr != nil {
			return LicenseResult{
				Valid:        false,
				ErrorCode:    CodeProductNotAllowed,
				ActivationID: parsed.Instance.ID,
				Message:      "License does not belong to this product",
			}, fmt.Errorf("%w: rollback deactivation of %s failed: %w", ErrUpstreamUnavailable, parsed.Instance.ID, rollbackErr)
		}
		return LicenseResult{Valid: false, ErrorCode: CodeProductNotAllowed, Message: "License does not belong to this product"}, nil
	}
	return LicenseResult{
		Valid:           true,
		Status:          StatusActive,
		ActivationID:    parsed.Instance.ID,
		ActivationsUsed: parsed.LicenseKey.ActivationUsage,
		MaxActivations:  parsed.LicenseKey.ActivationLimit,
		Message:         "License activated successfully",
	}, nil
}

func (p *LemonSqueezyProvider) Validate(ctx context.Context, req ValidateRequest) (LicenseResult, error) {
	body := map[string]string{"license_key": strings.TrimSpace(req.LicenseKey)}
	if req.ActivationID != "" {
		body["instance_id"] = strings.TrimSpace(req.ActivationID)
	}
	var parsed struct {
		Valid      bool   `json:"valid"`
		Error      string `json:"error"`
		LicenseKey struct {
			Status          string `json:"status"`
			ActivationLimit *int   `json:"activation_limit"`
			ActivationUsage *int   `json:"activation_usage"`
		} `json:"license_key"`
		Meta struct {
			StoreID   json.Number `json:"store_id"`
			ProductID json.Number `json:"product_id"`
		} `json:"meta"`
	}
	status, _, err := p.postLS(ctx, "/v1/licenses/validate", body, &parsed)
	if err != nil {
		return LicenseResult{}, err
	}
	if status < 200 || status >= 300 || !parsed.Valid {
		return lsHTTPFailureResult(status, parsed.Error, parsed.LicenseKey.Status, "License is not valid"), nil
	}
	if !p.checkMetaAllowed(parsed.Meta.StoreID, parsed.Meta.ProductID) {
		return LicenseResult{Valid: false, ErrorCode: CodeProductNotAllowed, Message: "License does not belong to this product"}, nil
	}
	return LicenseResult{
		Valid:           true,
		Status:          StatusActive,
		ActivationID:    req.ActivationID,
		ActivationsUsed: parsed.LicenseKey.ActivationUsage,
		MaxActivations:  parsed.LicenseKey.ActivationLimit,
		Message:         "License is valid",
	}, nil
}

func (p *LemonSqueezyProvider) Deactivate(ctx context.Context, req DeactivateRequest) (LicenseResult, error) {
	var parsed struct {
		Deactivated bool   `json:"deactivated"`
		Error       string `json:"error"`
	}
	status, _, err := p.postLS(ctx, "/v1/licenses/deactivate", map[string]string{
		"license_key": strings.TrimSpace(req.LicenseKey),
		"instance_id": strings.TrimSpace(req.ActivationID),
	}, &parsed)
	if err != nil {
		return LicenseResult{}, err
	}
	if status < 200 || status >= 300 || !parsed.Deactivated {
		return lsHTTPFailureResult(status, parsed.Error, "", "Failed to deactivate license"), nil
	}
	return LicenseResult{Valid: true, Message: "License deactivated successfully"}, nil
}
