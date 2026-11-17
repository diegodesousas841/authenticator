// Package admin compõe o contexto de oauth para o cmd/admin: só os casos de
// uso, sem rotas HTTP (veja ADR 0004 e ADR 0011).
package admin

import (
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/aesgcm"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/idgen"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/jose"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
)

// Os prazos da rotação, os mesmos padrões do cmd/api. Só a primeira chave de
// um tenant nasce pelo cmd/admin, e ela assina desde já.
const (
	activationDelay = 24 * time.Hour
	retentionPeriod = time.Hour
)

// Config são as opções de oauth no cmd/admin.
type Config struct {
	// Sealer cifra as chaves privadas com a chave mestra, a mesma do cmd/api.
	Sealer aesgcm.Sealer
}

// LoadConfig lê a chave mestra de KEY_ENCRYPTION_KEY.
func LoadConfig(getenv func(string) string) (Config, error) {
	sealer, err := aesgcm.LoadSealer(getenv("KEY_ENCRYPTION_KEY"))
	if err != nil {
		return Config{}, err
	}
	return Config{Sealer: sealer}, nil
}

// KeyRotator devolve o caso de uso que cria a próxima chave de um tenant.
func KeyRotator(d app.Deps, cfg Config) (*application.RotateKey, error) {
	policy, err := domain.NewRotationPolicy(activationDelay, retentionPeriod)
	if err != nil {
		return nil, fmt.Errorf("montando a política de rotação: %w", err)
	}
	return application.NewRotateKey(oauthpg.NewSigningKeys(d.DB), idgen.IDs{}, jose.NewGenerator(), cfg.Sealer, clock.System{}, policy), nil
}
