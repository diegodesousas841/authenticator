// Package api compõe o contexto de identity para o cmd/api: repositório no
// Postgres, hasher argon2id, casos de uso e rotas HTTP de administração de
// usuários (veja ADR 0004).
package api

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"strconv"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
	identityhttp "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/idgen"
	userpg "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// Config são as opções do contexto identity no cmd/api.
type Config struct {
	// Hashing são os parâmetros do argon2id. Abaixo dos mínimos do OWASP, o
	// Module recusa a configuração.
	Hashing argon2.Params
	// MaxConcurrentHashes limita os hashes simultâneos e, assim, o pico de
	// memória: MaxConcurrentHashes × Hashing.MemoryKiB.
	MaxConcurrentHashes int
}

// LoadConfig lê a configuração das variáveis de ambiente ARGON2_MEMORY_KIB,
// ARGON2_ITERATIONS, ARGON2_PARALLELISM e ARGON2_MAX_CONCURRENT. As ausentes
// ficam nos mínimos do OWASP e em GOMAXPROCS hashes simultâneos.
func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{Hashing: argon2.DefaultParams, MaxConcurrentHashes: runtime.GOMAXPROCS(0)}
	vars := []struct {
		name  string
		parse func(raw string) error
	}{
		{"ARGON2_MEMORY_KIB", func(raw string) (err error) { cfg.Hashing.MemoryKiB, err = parseUint32(raw); return err }},
		{"ARGON2_ITERATIONS", func(raw string) (err error) { cfg.Hashing.Iterations, err = parseUint32(raw); return err }},
		{"ARGON2_PARALLELISM", func(raw string) (err error) { cfg.Hashing.Parallelism, err = parseUint8(raw); return err }},
		{"ARGON2_MAX_CONCURRENT", func(raw string) (err error) { cfg.MaxConcurrentHashes, err = strconv.Atoi(raw); return err }},
	}
	for _, v := range vars {
		if raw := getenv(v.name); raw != "" {
			if err := v.parse(raw); err != nil {
				return Config{}, fmt.Errorf("%s inválido: %w", v.name, err)
			}
		}
	}
	return cfg, nil
}

// parseUint32 e parseUint8 leem inteiros que cabem no tipo de destino. A
// comparação com o máximo repete o que o bitSize do ParseUint já garante, mas
// é ela que mostra ao gosec (G115) que o valor cabe no tipo menor.
func parseUint32(raw string) (uint32, error) {
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || v > math.MaxUint32 {
		return 0, err
	}
	return uint32(v), nil
}

func parseUint8(raw string) (uint8, error) {
	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || v > math.MaxUint8 {
		return 0, err
	}
	return uint8(v), nil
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
