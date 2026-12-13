package licensing

import (
	"context"
	"strings"

	laravel "go.laravel.com"
)

// Config configures the Laravel licensing package.
type Config struct {
	TokenSecret    string
	InternalStore  InternalStore
	PortalConfig   PortalConfig
	Polar          *PolarProviderConfig
	LemonSqueezy   *LemonSqueezyProviderConfig
	ExtraProviders []Provider
	Engine         *Engine
	Portal         *PortalManager
}

// Package integrates the licensing Engine and PortalManager into a Laravel for Go app.
type Package struct {
	configure []func(*Config)
	cfg       Config
	engine    *Engine
	portal    *PortalManager
}

// New constructs a new licensing Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register wires *Package, *Engine, and *PortalManager into the Laravel service container.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		TokenSecret: env.String("LICENSE_TOKEN_SECRET", ""),
	}
	if orgID := strings.TrimSpace(env.String("POLAR_ORGANIZATION_ID", "")); orgID != "" {
		cfg.Polar = &PolarProviderConfig{
			BaseURL:        env.String("POLAR_API_BASE_URL", ""),
			APIVersion:     env.String("POLAR_API_VERSION", DefaultPolarAPIVersion),
			AccessToken:    env.String("POLAR_ACCESS_TOKEN", ""),
			OrganizationID: orgID,
		}
	}
	if storeID := strings.TrimSpace(env.String("LEMONSQUEEZY_STORE_ID", "")); storeID != "" {
		cfg.LemonSqueezy = &LemonSqueezyProviderConfig{
			BaseURL: env.String("LEMONSQUEEZY_API_BASE_URL", ""),
			StoreID: storeID,
		}
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	eng := cfg.Engine
	if eng == nil {
		eng = NewEngine(NewInternalProvider(cfg.InternalStore))
		if cfg.Polar != nil {
			eng.Register(NewPolarProvider(*cfg.Polar))
		}
		if cfg.LemonSqueezy != nil {
			eng.Register(NewLemonSqueezyProvider(*cfg.LemonSqueezy))
		}
		for _, extra := range cfg.ExtraProviders {
			eng.Register(extra)
		}
	}
	portal := cfg.Portal
	if portal == nil {
		portal = NewPortalManager(cfg.PortalConfig)
	}

	cfg.Engine = eng
	cfg.Portal = portal

	p.cfg = cfg
	p.engine = eng
	p.portal = portal

	app.Services(p)
	app.Services(p.engine)
	app.Services(p.portal)
	return nil
}

// Engine returns the configured multi-provider *Engine.
func (p *Package) Engine() *Engine { return p.engine }

// Portal returns the configured *PortalManager.
func (p *Package) Portal() *PortalManager { return p.portal }

// Config returns the active package configuration.
func (p *Package) Config() Config { return p.cfg }

// From retrieves the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// EngineFrom retrieves the registered *Engine from ctx.
func EngineFrom(ctx context.Context) *Engine {
	return laravel.ServicesOf[*Engine](ctx)
}

// PortalFrom retrieves the registered *PortalManager from ctx.
func PortalFrom(ctx context.Context) *PortalManager {
	return laravel.ServicesOf[*PortalManager](ctx)
}
