// Package api compõe o contexto de oauth para o cmd/api: chaves de assinatura
// no Postgres, geradas com o go-jose e cifradas com a chave mestra, emissão de
// tokens com os contextos client e access, casos de uso, rotas de
// administração e rotas públicas do issuer (veja ADR 0004 e ADR 0007).
package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/access"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/aesgcm"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/client"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/identity"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/idgen"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/jose"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/tenant"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

const (
	// DefaultActivationDelay é quanto uma chave nova fica só publicada antes de
	// assinar: folga para quem guarda o JWKS em cache por mais tempo que o
	// JWKSMaxAge que o authenticator anuncia.
	DefaultActivationDelay = 24 * time.Hour
	// DefaultRetentionPeriod é quanto uma chave substituída continua
	// publicada: a vida de um access token, com folga para relógios
	// desencontrados.
	DefaultRetentionPeriod = time.Hour
)

// Config são as opções do contexto oauth no cmd/api.
type Config struct {
	// IssuerBase é a URL pública do authenticator, sob a qual fica o issuer
	// de cada tenant.
	IssuerBase domain.IssuerBase
	// Sealer cifra as chaves privadas com a chave mestra, que não fica em
	// nenhum outro campo para não aparecer num log da configuração.
	Sealer          aesgcm.Sealer
	ActivationDelay time.Duration
	RetentionPeriod time.Duration
	// Frontend são as páginas de login e consentimento do frontend externo
	// (veja ADR 0010).
	Frontend application.FrontendURLs
	// AdminTenantSlug e AdminAudience são o tenant de sistema e a API admin,
	// cujos tokens abrem a administração (veja ADR 0011).
	AdminTenantSlug string
	AdminAudience   string
	policy          domain.RotationPolicy
}

// LoadConfig lê a configuração das variáveis de ambiente:
//
//   - ISSUER_BASE_URL, obrigatória: https, ou http só no loopback;
//   - KEY_ENCRYPTION_KEY, obrigatória: a chave mestra, 32 bytes em base64;
//   - SIGNING_KEY_ACTIVATION_DELAY, padrão DefaultActivationDelay, maior que
//     o cache do JWKS;
//   - SIGNING_KEY_RETENTION, padrão DefaultRetentionPeriod, de pelo menos a
//     vida de um token;
//   - LOGIN_UI_URL e CONSENT_UI_URL, obrigatórias: as páginas do frontend,
//     https, ou http só no loopback;
//   - ADMIN_TENANT_SLUG e ADMIN_AUDIENCE, o tenant de sistema e a API admin,
//     padrão application.DefaultAdminTenantSlug e
//     application.DefaultAdminAudience, os mesmos do cmd/admin.
func LoadConfig(getenv func(string) string) (Config, error) {
	base, err := domain.ParseIssuerBase(getenv("ISSUER_BASE_URL"))
	if err != nil {
		return Config{}, fmt.Errorf("ISSUER_BASE_URL inválido: %w", err)
	}
	sealer, err := aesgcm.LoadSealer(getenv("KEY_ENCRYPTION_KEY"))
	if err != nil {
		return Config{}, err
	}
	cfg := Config{IssuerBase: base, Sealer: sealer, ActivationDelay: DefaultActivationDelay, RetentionPeriod: DefaultRetentionPeriod}
	for name, dst := range map[string]*time.Duration{
		"SIGNING_KEY_ACTIVATION_DELAY": &cfg.ActivationDelay,
		"SIGNING_KEY_RETENTION":        &cfg.RetentionPeriod,
	} {
		if raw := getenv(name); raw != "" {
			if *dst, err = time.ParseDuration(raw); err != nil {
				return Config{}, fmt.Errorf("%s inválido: %w", name, err)
			}
		}
	}
	if cfg.ActivationDelay <= oauthhttp.JWKSMaxAge {
		return Config{}, fmt.Errorf("SIGNING_KEY_ACTIVATION_DELAY precisa passar do cache do JWKS, %s", oauthhttp.JWKSMaxAge)
	}
	if cfg.policy, err = domain.NewRotationPolicy(cfg.ActivationDelay, cfg.RetentionPeriod); err != nil {
		return Config{}, fmt.Errorf("SIGNING_KEY_RETENTION inválido: %w", err)
	}
	if cfg.Frontend.Login, err = parseFrontendURL("LOGIN_UI_URL", getenv("LOGIN_UI_URL")); err != nil {
		return Config{}, err
	}
	if cfg.Frontend.Consent, err = parseFrontendURL("CONSENT_UI_URL", getenv("CONSENT_UI_URL")); err != nil {
		return Config{}, err
	}
	cfg.AdminTenantSlug, cfg.AdminAudience = application.DefaultAdminTenantSlug, application.DefaultAdminAudience
	if slug := getenv("ADMIN_TENANT_SLUG"); slug != "" {
		cfg.AdminTenantSlug = slug
	}
	if audience := getenv("ADMIN_AUDIENCE"); audience != "" {
		cfg.AdminAudience = audience
	}
	return cfg, nil
}

// parseFrontendURL valida a página do frontend da variável name: uma URL
// absoluta sem fragmento, em https, ou em http só no loopback, como o issuer.
func parseFrontendURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%s precisa ser uma URL absoluta sem usuário nem fragmento: %q", name, raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return nil, fmt.Errorf("%s precisa usar https, ou http no loopback: %q", name, raw)
	}
	return u, nil
}

func isLoopback(host string) bool {
	addr, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && addr.IsLoopback())
}

// frontendOrigins são as origens das páginas do frontend, as únicas que o CORS
// da API dele libera.
func frontendOrigins(frontend application.FrontendURLs) []string {
	var origins []string
	for _, page := range []*url.URL{frontend.Login, frontend.Consent} {
		if origin := page.Scheme + "://" + page.Host; !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	return origins
}

// Contexts são os casos de uso de outros contextos de que oauth precisa. O
// cmd/api os obtém do bootstrap de cada contexto.
type Contexts struct {
	// Tenants traduz o slug do issuer no tenant.
	Tenants tenant.SlugResolver
	// Clients autentica os clients no /token.
	Clients client.Authentication
	// Permissions calcula as permissões efetivas de cada token.
	Permissions access.PermissionResolution
	// ClientLookup lê os clients no /authorize e identifica os public no
	// /token.
	ClientLookup client.Lookup
	// Users confere o login do frontend.
	Users identity.Authentication
	// Profiles lê o perfil do usuário no /userinfo.
	Profiles identity.UserLookup
}

// Modules devolve as rotas de administração das chaves e as rotas públicas do
// issuer, prontas para o cmd/api montar.
func Modules(d app.Deps, cfg Config, c Contexts) []httpserver.Module {
	keys := oauthpg.NewSigningKeys(d.DB)
	resolver := tenant.NewResolver(c.Tenants)
	now := clock.System{}
	ids := idgen.IDs{}
	directory := client.NewDirectory(c.ClientLookup)
	permissions := access.NewResolver(c.Permissions)
	requests := oauthpg.NewAuthorizationRequests(d.DB)
	consents := oauthpg.NewConsents(d.DB)
	sessions := oauthpg.NewLoginSessions(d.DB)
	codes := oauthpg.NewAuthorizationCodes(d.DB)
	tokens := idgen.Tokens{}
	refresh := oauthpg.NewRefreshTokens(d.DB)
	clients := client.NewAuthenticator(c.Clients)
	signer := jose.NewSigner()
	authorize := application.AuthorizeDeps{
		Tenants: resolver, Clients: directory, Permissions: permissions, Requests: requests, Sessions: sessions,
		Consents: consents, Codes: codes, Tokens: tokens, IDs: ids, Clock: now, IssuerBase: cfg.IssuerBase, Frontend: cfg.Frontend,
	}
	handlers := oauthhttp.NewHandlers(d.Logger, oauthhttp.UseCases{
		RotateKey:     application.NewRotateKey(keys, ids, jose.NewGenerator(), cfg.Sealer, now, cfg.policy),
		ListKeys:      application.NewListKeys(keys, now, cfg.policy),
		PublishedKeys: application.NewPublishedKeys(resolver, keys, now, cfg.policy),
		ResolveIssuer: application.NewResolveIssuer(resolver, cfg.IssuerBase),
		IssueClientCredentialsToken: application.NewIssueClientCredentialsToken(application.ClientCredentialsDeps{
			Tenants:     resolver,
			Clients:     clients,
			Permissions: permissions,
			Keys:        keys,
			IDs:         ids,
			Opener:      cfg.Sealer,
			Signer:      signer,
			Clock:       now,
			IssuerBase:  cfg.IssuerBase,
		}),
		Authorize: application.NewAuthorize(authorize),
		Resume:    application.NewResume(application.ResumeDeps{Authorize: authorize, Requests: requests, Sessions: sessions, Consents: consents}),
		Interaction: application.NewInteraction(application.InteractionDeps{
			Tenants: resolver, Clients: directory, Requests: requests, Users: identity.NewAuthenticator(c.Users),
			Tokens: tokens, Clock: now, IssuerBase: cfg.IssuerBase,
		}),
		RedeemAuthorizationCode: application.NewRedeemAuthorizationCode(application.AuthorizationCodeDeps{
			Tenants: resolver, Clients: clients, Directory: directory, Codes: codes,
			Keys: keys, IDs: ids, Opener: cfg.Sealer, Signer: signer, Clock: now, IssuerBase: cfg.IssuerBase,
			Families: refresh, FamilyIDs: ids, Tokens: tokens, IDSigner: signer,
		}),
		RefreshAccessToken: application.NewRefreshAccessToken(application.RefreshTokenDeps{
			Tenants: resolver, Clients: clients, Directory: directory, Refresh: refresh, Permissions: permissions,
			Keys: keys, IDs: ids, Opener: cfg.Sealer, Signer: signer, IDSigner: signer, Tokens: tokens, Clock: now, IssuerBase: cfg.IssuerBase,
		}),
		RevokeToken: application.NewRevokeToken(application.RevokeTokenDeps{
			Tenants: resolver, Clients: clients, Directory: directory, Refresh: refresh,
		}),
		IntrospectToken: application.NewIntrospectToken(application.IntrospectTokenDeps{
			Tenants: resolver, Clients: clients, Refresh: refresh, Keys: keys, Verifier: jose.NewVerifier(),
			Clock: now, IssuerBase: cfg.IssuerBase, Policy: cfg.policy,
		}),
		UserInfo: application.NewUserInfo(application.UserInfoDeps{
			Tenants: resolver, Keys: keys, Verifier: jose.NewVerifier(), Policy: cfg.policy,
			Profiles: identity.NewProfiles(c.Profiles), Clock: now, IssuerBase: cfg.IssuerBase,
		}),
	})
	return []httpserver.Module{
		{Prefix: oauthhttp.AdminPrefix, Handler: oauthhttp.AdminRoutes(handlers)},
		{Prefix: oauthhttp.IssuerPrefix, Handler: oauthhttp.IssuerRoutes(handlers, frontendOrigins(cfg.Frontend)...)},
	}
}

// AdminGuard devolve o middleware que exige o token da API admin, para o
// cmd/api aplicar a todo módulo de administração (veja ADR 0011). tenants
// traduz o slug do tenant de sistema.
func AdminGuard(d app.Deps, cfg Config, tenants tenant.SlugResolver) func(http.Handler) http.Handler {
	return oauthhttp.AdminGuard(d.Logger, application.NewAuthorizeAdmin(application.AuthorizeAdminDeps{
		Tenants: tenant.NewResolver(tenants), Keys: oauthpg.NewSigningKeys(d.DB), Verifier: jose.NewVerifier(), Policy: cfg.policy,
		Clock: clock.System{}, IssuerBase: cfg.IssuerBase, Slug: cfg.AdminTenantSlug, Audience: cfg.AdminAudience,
	}))
}
