// Package api compõe o contexto de oauth para o cmd/api: chaves de assinatura
// no Postgres, geradas com o go-jose e cifradas com a chave mestra, casos de
// uso, rotas de administração e rotas públicas do issuer (veja ADR 0004 e ADR
// 0007).
package api

import (
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/aesgcm"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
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
	policy          domain.RotationPolicy
}

// LoadConfig lê a configuração das variáveis de ambiente:
//
//   - ISSUER_BASE_URL, obrigatória: https, ou http só no loopback;
//   - KEY_ENCRYPTION_KEY, obrigatória: a chave mestra, 32 bytes em base64;
//   - SIGNING_KEY_ACTIVATION_DELAY, padrão DefaultActivationDelay, maior que
//     o cache do JWKS;
//   - SIGNING_KEY_RETENTION, padrão DefaultRetentionPeriod, de pelo menos a
//     vida de um token.
func LoadConfig(getenv func(string) string) (Config, error) {
	base, err := domain.ParseIssuerBase(getenv("ISSUER_BASE_URL"))
	if err != nil {
		return Config{}, fmt.Errorf("ISSUER_BASE_URL inválido: %w", err)
	}
	sealer, err := loadSealer(getenv("KEY_ENCRYPTION_KEY"))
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
	return cfg, nil
}

// loadSealer monta a cifra com a chave mestra. Os erros nunca citam a chave.
func loadSealer(encoded string) (aesgcm.Sealer, error) {
	if encoded == "" {
		return aesgcm.Sealer{}, errors.New("KEY_ENCRYPTION_KEY é obrigatório")
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return aesgcm.Sealer{}, errors.New("KEY_ENCRYPTION_KEY precisa estar em base64")
	}
	sealer, err := aesgcm.NewSealer(key)
	if err != nil {
		return aesgcm.Sealer{}, fmt.Errorf("KEY_ENCRYPTION_KEY inválido: %w", err)
	}
	return sealer, nil
}

// Modules devolve as rotas de administração das chaves e as rotas públicas do
// issuer, prontas para o cmd/api montar. tenants traduz o slug do issuer no
// contexto tenant, e o cmd/api o obtém do bootstrap dele.
func Modules(d app.Deps, cfg Config, tenants tenant.SlugResolver) []httpserver.Module {
	keys := oauthpg.NewSigningKeys(d.DB)
	resolver := tenant.NewResolver(tenants)
	now := clock.System{}
	handlers := oauthhttp.NewHandlers(d.Logger, oauthhttp.UseCases{
		RotateKey:     application.NewRotateKey(keys, idgen.IDs{}, jose.NewGenerator(), cfg.Sealer, now, cfg.policy),
		ListKeys:      application.NewListKeys(keys, now, cfg.policy),
		PublishedKeys: application.NewPublishedKeys(resolver, keys, now, cfg.policy),
		ResolveIssuer: application.NewResolveIssuer(resolver, cfg.IssuerBase),
	})
	return []httpserver.Module{
		{Prefix: oauthhttp.AdminPrefix, Handler: oauthhttp.AdminRoutes(handlers)},
		{Prefix: oauthhttp.IssuerPrefix, Handler: oauthhttp.IssuerRoutes(handlers)},
	}
}
