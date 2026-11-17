// Package api compõe o contexto de identity para o cmd/api: repositório no
// Postgres, hasher argon2id, casos de uso e rotas HTTP de administração de
// usuários (veja ADR 0004).
package api

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
	identityhttp "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/idgen"
	userpg "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// Config são as opções do contexto identity no cmd/api: as do hasher de
// senhas.
type Config = argon2.Config

// LoadConfig lê a configuração das variáveis de ambiente, como
// argon2.LoadConfig.
func LoadConfig(getenv func(string) string) (Config, error) {
	return argon2.LoadConfig(getenv)
}

// Identity é o contexto identity montado para o cmd/api, com um só hasher de
// senhas: o limite de hashes simultâneos, e com ele o pico de memória, vale
// para o cadastro e para o login juntos.
type Identity struct {
	deps   app.Deps
	hasher *argon2.Hasher
}

// New monta o contexto. Devolve erro se a configuração do hasher for recusada.
func New(d app.Deps, cfg Config) (*Identity, error) {
	hasher, err := argon2.NewHasher(cfg.Hashing, cfg.MaxConcurrentHashes)
	if err != nil {
		return nil, fmt.Errorf("montando o hasher de senhas: %w", err)
	}
	return &Identity{deps: d, hasher: hasher}, nil
}

// Module devolve as rotas de administração de usuários, prontas para o cmd/api
// montar.
func (i *Identity) Module() httpserver.Module {
	users := userpg.NewUsers(i.deps.DB)
	handlers := identityhttp.NewHandlers(i.deps.Logger, identityhttp.UseCases{
		Register: application.NewRegisterUser(users, i.hasher, idgen.IDs{}, clock.System{}),
		Get:      application.NewGetUser(users),
		List:     application.NewListUsers(users),
	})
	return httpserver.Module{Prefix: identityhttp.Prefix, Handler: identityhttp.Routes(handlers)}
}

// UserAuthenticator devolve o caso de uso que confere e-mail e senha, para o
// cmd/api entregar ao login do contexto oauth. Ele calcula o hash fictício na
// hora, por isso recebe ctx e roda uma vez, na inicialização.
func (i *Identity) UserAuthenticator(ctx context.Context) (*application.AuthenticateUser, error) {
	authenticate, err := application.NewAuthenticateUser(ctx, userpg.NewUsers(i.deps.DB), i.hasher)
	if err != nil {
		return nil, fmt.Errorf("montando a autenticação de usuários: %w", err)
	}
	return authenticate, nil
}

// Module devolve as rotas de administração de usuários, prontas para o cmd/api
// montar. Devolve erro se a configuração do hasher for recusada.
func Module(d app.Deps, cfg Config) (httpserver.Module, error) {
	identity, err := New(d, cfg)
	if err != nil {
		return httpserver.Module{}, err
	}
	return identity.Module(), nil
}

// UserFinder devolve o caso de uso que lê um usuário, para o cmd/api entregar a
// outros contextos.
func UserFinder(d app.Deps) *application.GetUser {
	return application.NewGetUser(userpg.NewUsers(d.DB))
}
