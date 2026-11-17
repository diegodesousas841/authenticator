package api_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/bootstrap/api"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

func TestLoadConfigUsesOWASPDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := api.LoadConfig(env(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Hashing != argon2.DefaultParams || cfg.MaxConcurrentHashes != runtime.GOMAXPROCS(0) {
		t.Errorf("LoadConfig() = %+v, quer os parâmetros do OWASP e GOMAXPROCS hashes simultâneos", cfg)
	}
}

func TestLoadConfigReadsEnvironment(t *testing.T) {
	t.Parallel()

	cfg, err := api.LoadConfig(env(map[string]string{
		"ARGON2_MEMORY_KIB":     "65536",
		"ARGON2_ITERATIONS":     "3",
		"ARGON2_PARALLELISM":    "4",
		"ARGON2_MAX_CONCURRENT": "8",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	want := api.Config{Hashing: argon2.Params{MemoryKiB: 65536, Iterations: 3, Parallelism: 4}, MaxConcurrentHashes: 8}
	if cfg != want {
		t.Errorf("LoadConfig() = %+v, quer %+v", cfg, want)
	}
}

func TestLoadConfigRejectsMalformedValues(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"ARGON2_MEMORY_KIB":     "muito",
		"ARGON2_ITERATIONS":     "-1",
		"ARGON2_PARALLELISM":    "256",
		"ARGON2_MAX_CONCURRENT": "1.5",
	}
	for name, value := range tests {
		if _, err := api.LoadConfig(env(map[string]string{name: value})); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("LoadConfig com %s=%q = %v, quer erro citando a variável", name, value, err)
		}
	}
}

// Parâmetros fracos derrubam o processo na inicialização, em vez de
// enfraquecer as senhas em silêncio.
func TestModuleRejectsWeakHashing(t *testing.T) {
	t.Parallel()

	weak := api.Config{Hashing: argon2.Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1}, MaxConcurrentHashes: 1}
	if _, err := api.Module(deps(), weak); !errors.Is(err, argon2.ErrWeakParams) {
		t.Errorf("Module = %v, quer ErrWeakParams", err)
	}
}

func TestModuleMountsUsersUnderTenant(t *testing.T) {
	t.Parallel()

	m := mustModule(t)
	if m.Prefix != "/admin/tenants/{tenantID}/users" {
		t.Errorf("Prefix = %q, quer /admin/tenants/{tenantID}/users", m.Prefix)
	}
}

// O corpo inválido é rejeitado antes do caso de uso, então a requisição
// confirma que as rotas de usuário estão ligadas sem precisar do banco.
func TestModuleServesUserRoutes(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	mustModule(t).Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{")))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST / com JSON inválido = %d, quer 400", rec.Code)
	}
}

func mustModule(t *testing.T) httpserver.Module {
	t.Helper()

	cfg, err := api.LoadConfig(env(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	m, err := api.Module(deps(), cfg)
	if err != nil {
		t.Fatalf("Module: %v", err)
	}
	return m
}

func deps() app.Deps {
	return app.Deps{Logger: slog.New(slog.DiscardHandler)}
}

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestUserAuthenticatorSharesTheHasher(t *testing.T) {
	t.Parallel()

	identity, err := api.New(deps(), api.Config{Hashing: argon2.DefaultParams, MaxConcurrentHashes: 1})
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	if _, err := identity.UserAuthenticator(t.Context()); err != nil {
		t.Errorf("UserAuthenticator = %v", err)
	}
}
