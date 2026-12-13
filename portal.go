package licensing

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultLoginTokenTTL       = 30 * time.Minute
	DefaultPortalSessionTTL    = 7 * 24 * time.Hour
	DefaultDownloadTokenTTL    = 10 * time.Minute
	DefaultNonceRedeemWindow   = 30 * time.Minute
	DefaultPortalOTPTTL        = 10 * time.Minute
	DefaultPortalMaxFailedOTP  = 5
	DefaultPortalOTPLockWindow = 15 * time.Minute
	DefaultPortalRequestLimit  = 5
	DefaultPortalRequestWindow = 15 * time.Minute
	DefaultResumeTokenTTL      = 10 * 24 * time.Hour
	DefaultResumeTokenDomain   = "subscription-resume"
)

var (
	// ErrTokenSecretEmpty is returned when signing a token without a secret.
	ErrTokenSecretEmpty = errors.New("licensing: token secret is empty")
	// ErrPortalRateLimited is returned when OTP requests exceed the sliding window limit.
	ErrPortalRateLimited = errors.New("licensing: too many portal requests")
	// ErrPortalLockedOut is returned when an email/scope hits max failed OTP attempts.
	ErrPortalLockedOut = errors.New("licensing: portal verification temporarily locked")
	// ErrInvalidOTP is returned when an OTP is malformed, wrong, expired, or already used.
	ErrInvalidOTP = errors.New("licensing: invalid or expired verification code")
)

// TokenPayload is the signed claim payload for HMAC magic-link, session, and download tokens.
type TokenPayload struct {
	Purpose string `json:"purpose"` // e.g. "login" | "session" | "download"
	AppID   string `json:"appId"`
	Email   string `json:"email"`
	Exp     int64  `json:"exp"`
	Nonce   string `json:"nonce,omitempty"`
}

func signTokenBody(body, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CreateMagicToken creates an HMAC-SHA256 signed base64url token (`<payload>.<sig>`).
func CreateMagicToken(payload TokenPayload, ttl time.Duration, secret string, now time.Time) (string, error) {
	if secret == "" {
		return "", ErrTokenSecretEmpty
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	payload.Exp = now.Unix() + int64(ttl/time.Second)
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + signTokenBody(body, secret), nil
}

// VerifyMagicToken verifies an HMAC-SHA256 magic token in constant time and checks
// both its purpose and expiration timestamp.
func VerifyMagicToken(token, expectedPurpose, secret string, now time.Time) (*TokenPayload, bool) {
	if token == "" || secret == "" {
		return nil, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, false
	}
	expected := signTokenBody(parts[0], secret)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(parts[1])) != 1 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var payload TokenPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, false
	}
	if payload.Purpose != expectedPurpose || payload.Exp*1000 <= now.UnixMilli() {
		return nil, false
	}
	return &payload, true
}

// NonceStillRedeemable reports whether a magic-link nonce used at usedAt is still
// within its idempotent redemption window (protecting against email link pre-fetchers).
func NonceStillRedeemable(usedAt *time.Time, window time.Duration, now time.Time) bool {
	if usedAt == nil {
		return false
	}
	if window <= 0 {
		window = DefaultNonceRedeemWindow
	}
	age := now.Sub(*usedAt)
	return age >= 0 && age < window
}

// --- Domain-Separated Resume Tokens (<subjectID>.<expiresAtMs>.<base64url-hmac>) ---

func resumeTokenSignature(secret, domain, payload string) string {
	if domain == "" {
		domain = DefaultResumeTokenDomain
	}
	kMac := hmac.New(sha256.New, []byte(secret))
	_, _ = kMac.Write([]byte(domain))
	derivedKey := kMac.Sum(nil)

	sigMac := hmac.New(sha256.New, derivedKey)
	_, _ = sigMac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(sigMac.Sum(nil))
}

// SignResumeToken signs a domain-separated 1-click resume token `<subjectID>.<expiresAtMs>.<sig>`.
func SignResumeToken(secret, domain, subjectID string, ttl time.Duration, now time.Time) string {
	secret = strings.TrimSpace(secret)
	subjectID = strings.TrimSpace(subjectID)
	if secret == "" || subjectID == "" {
		return ""
	}
	if ttl <= 0 {
		ttl = DefaultResumeTokenTTL
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expiresAt := now.UnixMilli() + ttl.Milliseconds()
	payload := fmt.Sprintf("%s.%d", subjectID, expiresAt)
	return payload + "." + resumeTokenSignature(secret, domain, payload)
}

// VerifyResumeToken validates a SignResumeToken string in constant time and returns subjectID.
func VerifyResumeToken(secret, domain, token string, now time.Time) (string, bool) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", false
	}
	expected := resumeTokenSignature(secret, domain, parts[0]+"."+parts[1])
	if len(parts[2]) != len(expected) || subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) != 1 {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || exp <= now.UnixMilli() {
		return "", false
	}
	return parts[0], true
}

// --- OTP & Session Token Primitives ---

var (
	portalSessionHexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sixDigitOTPRe      = regexp.MustCompile(`^\d{6}$`)
)

// IsWellFormedOTP reports whether code is exactly 6 ASCII digits.
func IsWellFormedOTP(code string) bool {
	return sixDigitOTPRe.MatchString(code)
}

// GenerateSixDigitOTP generates a cryptographically uniform 6-digit OTP ("100000"-"999999").
func GenerateSixDigitOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		return "", fmt.Errorf("licensing: generate otp: %w", err)
	}
	return strconv.FormatInt(100000+n.Int64(), 10), nil
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("licensing: random hex: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// HashedPortalSessionCode hashes a bearer portal session token for DB storage.
func HashedPortalSessionCode(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "session:sha256:" + hex.EncodeToString(sum[:])
}

// PortalSessionCodeCandidates returns both the modern SHA-256 hashed session code
// and the legacy plaintext `session:<token>` key for seamless lookup migration.
func PortalSessionCodeCandidates(token string) []string {
	if !portalSessionHexRe.MatchString(token) {
		return nil
	}
	return []string{HashedPortalSessionCode(token), "session:" + token}
}

// --- Sliding-Window Limiter & Brute-Force Failure Tracker ---

// SlidingWindowLimiter is a thread-safe sliding-window rate limiter supporting
// Release so failed downstream sends (e.g. transient email errors) don't burn slots.
type SlidingWindowLimiter struct {
	mu            sync.Mutex
	limit         int
	window        time.Duration
	entries       map[string][]time.Time
	nowFunc       func() time.Time
	lastSweep     time.Time
	opsSinceSweep int
}

// NewSlidingWindowLimiter constructs a SlidingWindowLimiter.
func NewSlidingWindowLimiter(limit int, window time.Duration) *SlidingWindowLimiter {
	return &SlidingWindowLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string][]time.Time),
		nowFunc: time.Now,
	}
}

// SetClock overrides the clock used by SlidingWindowLimiter.
func (l *SlidingWindowLimiter) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	l.mu.Lock()
	l.nowFunc = fn
	l.mu.Unlock()
}

func (l *SlidingWindowLimiter) sweepLocked(now time.Time) int {
	cutoff := now.Add(-l.window)
	removed := 0
	for k, prev := range l.entries {
		kept := prev[:0]
		for _, t := range prev {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(l.entries, k)
			removed++
		} else {
			l.entries[k] = kept
		}
	}
	l.lastSweep = now
	l.opsSinceSweep = 0
	return removed
}

func (l *SlidingWindowLimiter) maybeSweepLocked(now time.Time) {
	l.opsSinceSweep++
	if l.lastSweep.IsZero() {
		l.lastSweep = now
		return
	}
	if now.Sub(l.lastSweep) >= l.window || l.opsSinceSweep >= 64 {
		l.sweepLocked(now)
	}
}

// Cleanup removes all keys whose sliding-window entries have expired and returns
// the number of keys purged.
func (l *SlidingWindowLimiter) Cleanup() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sweepLocked(l.nowFunc())
}

// Allow checks whether key is within its quota and records an attempt when allowed.
func (l *SlidingWindowLimiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFunc()
	l.maybeSweepLocked(now)
	cutoff := now.Add(-l.window)
	prev := l.entries[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.entries[key] = kept
		retry := kept[0].Add(l.window).Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	kept = append(kept, now)
	l.entries[key] = kept
	return true, 0
}

// Release removes the most recent recorded slot for key.
func (l *SlidingWindowLimiter) Release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.entries[key]
	if len(prev) <= 1 {
		delete(l.entries, key)
		return
	}
	l.entries[key] = prev[:len(prev)-1]
}

// FailureTracker tracks failed verification attempts within a rolling lockout window.
type FailureTracker struct {
	mu            sync.Mutex
	maxFailures   int
	window        time.Duration
	entries       map[string][]time.Time
	nowFunc       func() time.Time
	lastSweep     time.Time
	opsSinceSweep int
}

// NewFailureTracker constructs a FailureTracker.
func NewFailureTracker(maxFailures int, window time.Duration) *FailureTracker {
	return &FailureTracker{
		maxFailures: maxFailures,
		window:      window,
		entries:     make(map[string][]time.Time),
		nowFunc:     time.Now,
	}
}

// SetClock overrides the clock used by FailureTracker.
func (f *FailureTracker) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	f.mu.Lock()
	f.nowFunc = fn
	f.mu.Unlock()
}

func (f *FailureTracker) sweepLocked(now time.Time) int {
	cutoff := now.Add(-f.window)
	removed := 0
	for k, prev := range f.entries {
		kept := prev[:0]
		for _, t := range prev {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(f.entries, k)
			removed++
		} else {
			f.entries[k] = kept
		}
	}
	f.lastSweep = now
	f.opsSinceSweep = 0
	return removed
}

func (f *FailureTracker) maybeSweepLocked(now time.Time) {
	f.opsSinceSweep++
	if f.lastSweep.IsZero() {
		f.lastSweep = now
		return
	}
	if now.Sub(f.lastSweep) >= f.window || f.opsSinceSweep >= 64 {
		f.sweepLocked(now)
	}
}

// Cleanup removes all keys whose failure entries have expired and returns
// the number of keys purged.
func (f *FailureTracker) Cleanup() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sweepLocked(f.nowFunc())
}

// IsLocked reports whether key has reached maxFailures within window.
func (f *FailureTracker) IsLocked(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.nowFunc()
	f.maybeSweepLocked(now)
	cutoff := now.Add(-f.window)
	prev := f.entries[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(f.entries, key)
		return false
	}
	f.entries[key] = kept
	return len(kept) >= f.maxFailures
}

// RecordFailure records one failed attempt and reports whether key is now locked out.
func (f *FailureTracker) RecordFailure(key string) (lockedNow bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.nowFunc()
	f.maybeSweepLocked(now)
	cutoff := now.Add(-f.window)
	prev := f.entries[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	f.entries[key] = kept
	return len(kept) >= f.maxFailures
}

// Reset clears failure history for key.
func (f *FailureTracker) Reset(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, key)
}

// --- Brute-Force-Guarded OTP Customer Portal Store & Manager ---

// PortalStore persists pending OTP codes and hashed customer portal sessions.
type PortalStore interface {
	// SaveOTP replaces any pending (unused) OTPs for (scope, email) while
	// preserving active sessions and burned nonces.
	SaveOTP(ctx context.Context, scope, email, code string, expiresAt time.Time) error
	// ConsumeOTP atomically verifies and burns an unexpired matching OTP.
	ConsumeOTP(ctx context.Context, scope, email, code string, now time.Time) (bool, error)
	// PurgePendingOTPs deletes unused OTPs for (scope, email), e.g. on brute-force lockout.
	PurgePendingOTPs(ctx context.Context, scope, email string) error
	// SaveSession stores a hashed portal session code (`session:sha256:...`).
	SaveSession(ctx context.Context, scope, email, hashedCode string, expiresAt time.Time) error
	// LookupSession resolves an email from any candidate session code (`session:sha256:...` or legacy `session:...`).
	LookupSession(ctx context.Context, scope string, candidates []string, now time.Time) (string, bool, error)
	// RevokeSession removes any session matching candidates.
	RevokeSession(ctx context.Context, scope string, candidates []string) error
}

type memoryOTPEntry struct {
	code      string
	expiresAt time.Time
	used      bool
}

type memorySessionEntry struct {
	email     string
	expiresAt time.Time
}

// MemoryPortalStore is a thread-safe in-memory PortalStore with opportunistic expiration cleanup.
type MemoryPortalStore struct {
	mu            sync.Mutex
	otps          map[string]memoryOTPEntry
	sessions      map[string]memorySessionEntry // key: scope + "\x00" + code
	nowFunc       func() time.Time
	lastSweep     time.Time
	opsSinceSweep int
}

// NewMemoryPortalStore constructs a MemoryPortalStore.
func NewMemoryPortalStore() *MemoryPortalStore {
	return &MemoryPortalStore{
		otps:     make(map[string]memoryOTPEntry),
		sessions: make(map[string]memorySessionEntry),
		nowFunc:  time.Now,
	}
}

// SetClock overrides the clock used by MemoryPortalStore for opportunistic cleanup on writes.
func (s *MemoryPortalStore) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.nowFunc = fn
	s.mu.Unlock()
}

func (s *MemoryPortalStore) ensureInitLocked() {
	if s.otps == nil {
		s.otps = make(map[string]memoryOTPEntry)
	}
	if s.sessions == nil {
		s.sessions = make(map[string]memorySessionEntry)
	}
	if s.nowFunc == nil {
		s.nowFunc = time.Now
	}
}

func (s *MemoryPortalStore) sweepLocked(now time.Time) int {
	removed := 0
	for k, entry := range s.otps {
		if entry.used || !entry.expiresAt.After(now) {
			delete(s.otps, k)
			removed++
		}
	}
	for k, entry := range s.sessions {
		if !entry.expiresAt.After(now) {
			delete(s.sessions, k)
			removed++
		}
	}
	s.lastSweep = now
	s.opsSinceSweep = 0
	return removed
}

func (s *MemoryPortalStore) maybeSweepLocked(now time.Time) {
	s.opsSinceSweep++
	if s.lastSweep.IsZero() {
		s.lastSweep = now
		return
	}
	if now.Sub(s.lastSweep) >= time.Minute || s.opsSinceSweep >= 64 {
		s.sweepLocked(now)
	}
}

// Cleanup removes all expired or consumed OTPs and expired sessions as of now,
// returning the total number of entries removed.
func (s *MemoryPortalStore) Cleanup(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	if now.IsZero() {
		now = s.nowFunc().UTC()
	}
	return s.sweepLocked(now)
}

func portalScopeEmailKey(scope, email string) string {
	return scope + ":" + strings.ToLower(strings.TrimSpace(email))
}

func (s *MemoryPortalStore) SaveOTP(_ context.Context, scope, email, code string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	s.maybeSweepLocked(s.nowFunc().UTC())
	s.otps[portalScopeEmailKey(scope, email)] = memoryOTPEntry{
		code:      code,
		expiresAt: expiresAt,
	}
	return nil
}

func (s *MemoryPortalStore) ConsumeOTP(_ context.Context, scope, email, code string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	s.maybeSweepLocked(now)
	k := portalScopeEmailKey(scope, email)
	entry, ok := s.otps[k]
	if !ok {
		return false, nil
	}
	if entry.used || !entry.expiresAt.After(now) {
		delete(s.otps, k)
		return false, nil
	}
	if subtle.ConstantTimeCompare([]byte(entry.code), []byte(code)) != 1 {
		return false, nil
	}
	delete(s.otps, k)
	return true, nil
}

func (s *MemoryPortalStore) PurgePendingOTPs(_ context.Context, scope, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	k := portalScopeEmailKey(scope, email)
	if entry, ok := s.otps[k]; ok && !entry.used {
		delete(s.otps, k)
	}
	return nil
}

func (s *MemoryPortalStore) SaveSession(_ context.Context, scope, email, hashedCode string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	s.maybeSweepLocked(s.nowFunc().UTC())
	s.sessions[scope+"\x00"+hashedCode] = memorySessionEntry{
		email:     strings.ToLower(strings.TrimSpace(email)),
		expiresAt: expiresAt,
	}
	return nil
}

func (s *MemoryPortalStore) LookupSession(_ context.Context, scope string, candidates []string, now time.Time) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	s.maybeSweepLocked(now)
	for _, c := range candidates {
		key := scope + "\x00" + c
		entry, ok := s.sessions[key]
		if !ok {
			continue
		}
		if !entry.expiresAt.After(now) {
			delete(s.sessions, key)
			continue
		}
		return entry.email, true, nil
	}
	return "", false, nil
}

func (s *MemoryPortalStore) RevokeSession(_ context.Context, scope string, candidates []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureInitLocked()
	for _, c := range candidates {
		delete(s.sessions, scope+"\x00"+c)
	}
	return nil
}

// PortalConfig configures PortalManager.
type PortalConfig struct {
	Store             PortalStore
	OTPTTL            time.Duration
	SessionTTL        time.Duration
	MaxFailedAttempts int
	LockWindow        time.Duration
	RequestLimit      int
	RequestWindow     time.Duration
	Now               func() time.Time
}

// PortalManager coordinates rate-limited OTP issuance, brute-force lockout,
// atomic OTP verification, and hashed session lookup for customer license portals.
type PortalManager struct {
	store      PortalStore
	otpTTL     time.Duration
	sessionTTL time.Duration
	limiter    *SlidingWindowLimiter
	failures   *FailureTracker
	nowFunc    func() time.Time
}

// NewPortalManager constructs a PortalManager with safe security defaults.
func NewPortalManager(cfg PortalConfig) *PortalManager {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	store := cfg.Store
	if store == nil {
		ms := NewMemoryPortalStore()
		ms.SetClock(nowFn)
		store = ms
	}
	otpTTL := cfg.OTPTTL
	if otpTTL <= 0 {
		otpTTL = DefaultPortalOTPTTL
	}
	sessionTTL := cfg.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = DefaultPortalSessionTTL
	}
	maxFail := cfg.MaxFailedAttempts
	if maxFail <= 0 {
		maxFail = DefaultPortalMaxFailedOTP
	}
	lockWin := cfg.LockWindow
	if lockWin <= 0 {
		lockWin = DefaultPortalOTPLockWindow
	}
	reqLim := cfg.RequestLimit
	if reqLim <= 0 {
		reqLim = DefaultPortalRequestLimit
	}
	reqWin := cfg.RequestWindow
	if reqWin <= 0 {
		reqWin = DefaultPortalRequestWindow
	}

	lim := NewSlidingWindowLimiter(reqLim, reqWin)
	lim.SetClock(nowFn)
	fail := NewFailureTracker(maxFail, lockWin)
	fail.SetClock(nowFn)

	return &PortalManager{
		store:      store,
		otpTTL:     otpTTL,
		sessionTTL: sessionTTL,
		limiter:    lim,
		failures:   fail,
		nowFunc:    nowFn,
	}
}

// RequestCode issues a fresh 6-digit OTP for (scope, email), subject to rate limits.
// Call ReleaseRequestQuota(scope, email) if email delivery fails transiently.
func (m *PortalManager) RequestCode(ctx context.Context, scope, email string) (code string, retryAfter time.Duration, err error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return "", 0, ErrInvalidOTP
	}
	key := portalScopeEmailKey(scope, email)
	if allowed, retry := m.limiter.Allow(key); !allowed {
		return "", retry, ErrPortalRateLimited
	}
	code, err = GenerateSixDigitOTP()
	if err != nil {
		m.limiter.Release(key)
		return "", 0, err
	}
	expiresAt := m.nowFunc().UTC().Add(m.otpTTL)
	if err := m.store.SaveOTP(ctx, scope, email, code, expiresAt); err != nil {
		m.limiter.Release(key)
		return "", 0, err
	}
	return code, 0, nil
}

// ReleaseRequestQuota refunds one rate-limit slot when downstream mail sending fails.
func (m *PortalManager) ReleaseRequestQuota(scope, email string) {
	m.limiter.Release(portalScopeEmailKey(scope, email))
}

// VerifyCode validates a 6-digit OTP, enforces brute-force lockout (purging pending
// OTPs once locked), and returns a raw 64-char hex bearer session token whose
// SHA-256 digest is stored in PortalStore.
func (m *PortalManager) VerifyCode(ctx context.Context, scope, email, code string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	code = strings.TrimSpace(code)
	key := portalScopeEmailKey(scope, email)
	if m.failures.IsLocked(key) {
		return "", ErrPortalLockedOut
	}

	now := m.nowFunc().UTC()
	consumed := false
	if IsWellFormedOTP(code) {
		var err error
		consumed, err = m.store.ConsumeOTP(ctx, scope, email, code, now)
		if err != nil {
			return "", err
		}
	}
	if !consumed {
		if m.failures.RecordFailure(key) {
			_ = m.store.PurgePendingOTPs(ctx, scope, email)
			return "", ErrPortalLockedOut
		}
		return "", ErrInvalidOTP
	}

	m.failures.Reset(key)
	sessionToken, err := RandomHex(32)
	if err != nil {
		return "", err
	}
	expiresAt := now.Add(m.sessionTTL)
	if err := m.store.SaveSession(ctx, scope, email, HashedPortalSessionCode(sessionToken), expiresAt); err != nil {
		return "", err
	}
	return sessionToken, nil
}

// ValidateSession validates a raw 64-char hex bearer session token and returns the
// authenticated customer email.
func (m *PortalManager) ValidateSession(ctx context.Context, scope, sessionToken string) (string, bool, error) {
	candidates := PortalSessionCodeCandidates(strings.TrimSpace(sessionToken))
	if len(candidates) == 0 {
		return "", false, nil
	}
	return m.store.LookupSession(ctx, scope, candidates, m.nowFunc().UTC())
}

// RevokeSession invalidates an active customer portal session token.
func (m *PortalManager) RevokeSession(ctx context.Context, scope, sessionToken string) error {
	candidates := PortalSessionCodeCandidates(strings.TrimSpace(sessionToken))
	if len(candidates) == 0 {
		return nil
	}
	return m.store.RevokeSession(ctx, scope, candidates)
}
