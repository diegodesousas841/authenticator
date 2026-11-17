// Package admin compõe o contexto de identity para o cmd/admin: só os casos de
// uso, sem rotas HTTP (veja ADR 0004 e ADR 0011).
package admin

import (
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/idgen"
	userpg "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
)

// LoadConfig lê a configuração do hasher, a mesma do cmd/api (veja
// argon2.LoadConfig).
func LoadConfig(getenv func(string) string) (argon2.Config, error) {
	return argon2.LoadConfig(getenv)
}

// UserRegistrar devolve o caso de uso que cadastra usuários. Devolve erro se a
// configuração do hasher for recusada.
func UserRegistrar(d app.Deps, cfg argon2.Config) (*application.RegisterUser, error) {
	hasher, err := argon2.NewHasher(cfg.Hashing, cfg.MaxConcurrentHashes)
	if err != nil {
		return nil, fmt.Errorf("montando o hasher de senhas: %w", err)
	}
	return application.NewRegisterUser(userpg.NewUsers(d.DB), hasher, idgen.IDs{}, clock.System{}), nil
}

// UserFinder devolve o caso de uso que lê um usuário, para conferir quem
// recebe um papel.
func UserFinder(d app.Deps) *application.GetUser {
	return application.NewGetUser(userpg.NewUsers(d.DB))
}
